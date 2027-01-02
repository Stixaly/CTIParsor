"""
Descriptions for named STIX objects that the report itself never describes (ADR-0093).

An object Stage 4 emits without a `description` gets the sentences of the report
that name it, rendered as Markdown.  Matching is on the object's names alone, no
model is involved, so every sentence shown is the report's own text.
"""
from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from functools import cached_property
from typing import TYPE_CHECKING

from api.logging_config import get_logger
from models.schemas import Mention
from pipeline.env_flags import env_bool
from pipeline.evidence_span import Span, locate, sentence_bounds, sentence_index_of
from pipeline.markdown_text import blockquote, collapse_whitespace, escape_inline, escape_line
from pipeline.regex_safety import compile_pattern, continues_a_word, glued_to_a_word
from pipeline.url_case import cased_tail, writes_tail

if TYPE_CHECKING:
    from models.schemas import RawEntity

logger = get_logger(__name__)

#: The STIX types whose objects get a description from their mentions.  An
#: attack-pattern is one of them (ADR-0107): the report's sentences that name it
#: — by its name or by its bare ATT&CK id — justify the technique.
MENTION_TYPES: frozenset[str] = frozenset(
    {"malware", "threat-actor", "intrusion-set", "campaign", "tool", "infrastructure",
     "attack-pattern"}
)

# Shorter names are noise: "US" and "C2" occur inside ordinary sentences.
_MIN_NAME_LENGTH = 3

#: The extractors that report only the occurrences their model tagged.  The gazetteer is not one of
#: them: it reads the whole report, and leaves out on purpose the uses of a name as an ordinary word.
_MODEL_SOURCES: frozenset[str] = frozenset({"cyner", "gliner"})

#: Characters of a model's quote shown on a review card.
_QUOTE_SHOWN = 300

#: A name in capitals this short must be written in capitals to be the name.
_ACRONYM_LENGTH = 3

#: Trailing punctuation ignored when two quotes are compared for sameness: the
#: extractor's quote and the report's sentence can end one with and one without
#: the final period.
_TRAILING_PUNCTUATION = ".,;:!?…"


def quote_key(sentence: str) -> str:
    """The key two quoted sentences are deduplicated on: whitespace collapsed,
    trailing punctuation stripped, so a quote that ends without its final period
    and the report's sentence that has it count as the same quote."""
    return collapse_whitespace(sentence).rstrip(_TRAILING_PUNCTUATION)


def _lower_keep_offsets(text: str) -> str:
    """`text` lower-cased one character at a time, keeping any whose lower case
    is longer than one character ("İ" → "i" + U+0307): the result has the same
    length as `text`, so an offset in it names the same offset in `text`.
    Names are lowered with the SAME expression as the sentences, so a name
    holding "İ" is searched for exactly as the text writes it (#1250)."""
    return "".join(c if len(c.lower()) != 1 else c.lower() for c in text)


def find_mentions(text: str, names_by_id: Mapping[str, Sequence[str]], *,
                  limit: int = 3, max_chars: int = 400,
                  cased: Collection[str] = frozenset()) -> dict[str, list[str]]:
    """The sentences of `text` that name each id, in document order.

    A name matches case-insensitively, at a word boundary; a name in `cased`
    (compared lower-cased) only where the text writes it with an initial
    capital, since it is also an ordinary word ("Silence", not "went into
    silence"); a URL only where its path is written with the same case (#1421).
    At most `limit` sentences per id, each collapsed to one line and
    cut to `max_chars`, around the name when it is past the cut.  Only ids with at least one sentence are in the result.
    """
    # The needles are lowered with the same per-character expression as the
    # sentences below, so the two sides of `find` agree even where `str.lower()`
    # is not length-preserving ("İ") (#1250).
    cased_keys = {_lower_keep_offsets(collapse_whitespace(name)) for name in cased}
    needles: dict[str, list[tuple[str, bool, str]]] = {}
    for mention_id, names in names_by_id.items():
        kept = [(key, key in cased_keys, cased_tail(name))
                for key, name in ((_lower_keep_offsets(collapse_whitespace(name)), name) for name in names)
                if len(key) >= _MIN_NAME_LENGTH]
        if kept:
            needles[mention_id] = kept

    # The report is split once, not once per object: it can hold hundreds of
    # thousands of characters and a hundred objects.
    found: dict[str, dict[str, str]] = {mention_id: {} for mention_id in needles}     # sentence -> excerpt
    for start, end in sentence_bounds(text):
        # Collapsed: a PDF breaks lines inside a name ("Lazarus\nGroup"), and two
        # sentences that differ only in their line breaks are shown once.
        key = collapse_whitespace(text[start:end])
        # Lower-cased one character at a time, keeping any whose lower case is
        # longer ("İ"): the copy keeps the sentence's offsets, so the casing of
        # a match can be read in `key` at the same position — and the needles,
        # lowered the same way above, meet it (#1250).
        lowered = _lower_keep_offsets(key)
        for mention_id, kept in needles.items():
            shown = found[mention_id]
            if len(shown) >= limit or key in shown:
                continue
            at = min((span for name, initial_capital, tail in kept
                      if (span := _named(key, lowered, name, initial_capital, tail)) is not None), default=None)
            if at is not None:
                shown[key] = (_clip(key, max_chars) if at[1] <= max_chars
                              else _excerpt_around(key, 0, len(key), *at, max_chars))

    return {mention_id: list(shown.values()) for mention_id, shown in found.items() if shown}


def mention_description(report_name: str, sentences: Sequence[str]) -> str | None:
    """The Markdown description of an object from its `sentences`, or None without any.

    Each sentence is a blockquote, with a blank line before the next: two `>`
    lines in a row would merge into one quote.
    """
    if not sentences:
        return None
    # Collapsed: a blank line in the name would end the paragraph before the closing `*`.
    name = collapse_whitespace(report_name)
    head = f"Mentioned in *{escape_inline(name)}*:" if name else "Mentioned in the report:"
    return "\n\n".join([head, *(blockquote(sentence) for sentence in sentences)])


def technique_description(report_name: str, sentences: Sequence[str], summary: str = "", *,
                          limit: int = 3, max_chars: int = 400) -> str | None:
    """The Markdown description of an attack-pattern (ADR-0107), or None without any.

    The report's sentences that justify the technique come first, in the
    ADR-0093 form (`Mentioned in *<report name>*:`, each sentence a blockquote,
    cut to `max_chars`, at most `limit` of them); then the extractor's own
    `summary`, marked as the model's — a quote and a summary are not the same
    claim, and a reader of the Markdown must tell them apart.  The summary is
    escaped, defanged and bounded like a quote: the model can copy hostile
    report content into it (raw HTML, a `javascript:` link), and a description
    is rendered as Markdown (security review of #976).
    """
    seen: set[str] = set()
    quotes: list[str] = []
    for sentence in sentences:
        key = quote_key(sentence)
        if key and key not in seen:
            seen.add(key)
            quotes.append(_clip(collapse_whitespace(sentence), max_chars))
    blocks = []
    if quotes:
        blocks.append(mention_description(report_name, quotes[:limit]))
    if summary.strip():
        bounded = _clip(collapse_whitespace(summary), max_chars)
        blocks.append(f"**Model summary:** {escape_line(bounded)}")
    return "\n\n".join(block for block in blocks if block) or None


def _named(sentence: str, lowered: str, name: str, initial_capital: bool,
           tail: str = "") -> tuple[int, int] | None:
    """The first span where `name` occurs in `lowered` as a whole word, written in
    `sentence` with an initial capital when `initial_capital` is set, and with
    `tail`, the path of a URL, in the same case; None without any."""
    pos = lowered.find(name)
    while pos != -1:
        if (not glued_to_a_word(lowered, pos, pos + len(name))
                and (not initial_capital or sentence[pos].isupper())
                and writes_tail(sentence[pos:pos + len(name)], tail)):
            return pos, pos + len(name)
        pos = lowered.find(name, pos + 1)
    return None


def _clip(sentence: str, max_chars: int) -> str:
    """`sentence` cut to `max_chars` characters, with an ellipsis if it was cut.

    The space left before the cut is dropped, so the ellipsis follows the word.
    """
    if len(sentence) <= max_chars:
        return sentence
    return sentence[:max_chars].rstrip() + "…"


def _excerpt_around(text: str, s: int, e: int, start: int, end: int, limit: int) -> str:
    """The value at text[start:end], on one line, with as many whole words of its
    sentence text[s:e] on each side as `limit` allows."""
    if end - start > limit:      # a URL longer than the excerpt: its start
        return ("…" if start > s else "") + _clip(collapse_whitespace(text[start:end]), limit)
    side = (limit - (end - start)) // 2
    # One character more than the side, to know whether the cut falls inside a word.
    before = text[max(s, start - side - 1):start]
    after = text[end:min(e, end + side + 1)]
    if start - side - 1 > s:
        before = before[_first_blank(before):]
    if end + side + 1 < e:
        after = after[:len(after) - _first_blank(after[::-1])]
    excerpt = collapse_whitespace(before + text[start:end] + after)
    return ("…" if start - side - 1 > s else "") + excerpt + ("…" if end + side + 1 < e else "")


def _first_blank(text: str) -> int:
    """The offset of the first blank of `text`, its length without any."""
    return next((i for i, ch in enumerate(text) if ch.isspace()), len(text))


# ── #966 — mention spans: where each entity occurs in the report's text ─────
#
# The report's text is UNTRUSTED input: everything below matches with literal
# `str.find` or an escaped, re2-guarded pattern — no eval, no shell, no HTML.
# The spans are plain integers, stored as JSON through parameterised queries
# and rendered as DOM offsets; the report text itself never becomes markup.

#: Mentions kept per entity.  Beyond it the list is truncated AND the
#: truncation is returned by locate_mentions() (and logged), so a huge or
#: adversarial report can neither inflate the store nor pass silently.
MENTION_CAP = 50

#: Entity types whose value a report may write defanged ("evil[.]com").
_DEFANGABLE_TYPES = frozenset({"domain", "url", "email", "ipv4", "ipv6"})
#: Hash types: the stored value is the de-wrapped hash, the text may wrap it
#: across lines inside a table cell, so the match tolerates whitespace.
_HASH_TYPES = frozenset({"md5", "sha1", "sha256", "sha512"})

#: A value shorter than this matches almost anywhere; no span is recorded for
#: it (the entity keeps an empty mention list — "no proof" stays visible).
_MIN_VALUE_LENGTH = 2

#: Sentence shown as a mention's evidence, cut to this many characters.
_MENTION_SENTENCE_MAX = 400

#: A sentence read whole to decide something (a denial) is at most this long.
_WHOLE_SENTENCE_MAX = 5_000


def _lower_with_map(text: str) -> tuple[str, list[int]]:
    """`text.lower()` with, per emitted character, the offset in `text` it came
    from: `str.lower()` is not length-preserving (U+0130 → two chars), so a
    match offset in the lowered text names the wrong offset in the original
    without this map — same invariant as the gazetteer's `_lower_index_map`."""
    chars: list[str] = []
    imap: list[int] = []
    for i, ch in enumerate(text):
        for c in ch.lower():
            chars.append(c)
            imap.append(i)
    return "".join(chars), imap


def defanged_variants(value: str) -> list[str]:
    """The defanged spellings of a refanged value a report may carry instead
    ("evil[.]com", "hxxp://…", "me[at]evil.com") — the Python twin of the
    frontend's generateDefangedVariants, so both views highlight the same
    occurrences."""
    variants: set[str] = set()
    dot_forms = ("[.]", "(.)", "{.}")
    if "." in value:
        for d in dot_forms:
            variants.add(value.replace(".", d))
        last = value.rfind(".")
        for d in dot_forms:
            variants.add(value[:last] + d + value[last + 1:])
    if value.lower().startswith(("http://", "https://")):
        for v in [value, *variants]:
            hxxp = v.replace("http", "hxxp", 1) if v.lower().startswith("http") else v
            variants.add(hxxp)
            variants.add(v.replace("://", "[://]"))
            variants.add(v.replace(":", "[:]"))
            variants.add(hxxp.replace("://", "[://]"))
            variants.add(hxxp.replace(":", "[:]"))
    if "@" in value:
        for v in [value, *variants]:
            for a in ("[at]", "(at)", "[@]", "(@)", "{@}"):
                variants.add(v.replace("@", a, 1))
    variants.discard(value)
    return sorted(variants)


#: A defangable character and the spellings a report may write for it, as one
#: alternation — so "hxxp://evil-c2[.]example[.]com/gate.php" (scheme AND dots
#: defanged, mixed forms included) matches the refanged value.  Every branch
#: is a literal run, so the pattern is linear under re2 and under re.
_CHAR_CLASS = {
    ".": r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})",
    ":": r"(?::|\[:\]|\(:\))",
    "@": r"(?:@|\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\{at\})",
}
_SCHEME = r"(?:https?|hxxps?|ftps?|fxxps?|meow)(?::|\[:\]|\(:\))//"


def _needle_pattern(value: str) -> str:
    """A regex matching every defanged spelling of `value`, or the escaped
    value itself when it carries nothing defangable."""
    low = value.lower()
    if low.startswith(("http://", "https://")):
        rest = value[value.index("://") + 3:]
        body = _SCHEME + "".join(_CHAR_CLASS.get(c, re.escape(c)) for c in rest)
    else:
        body = "".join(_CHAR_CLASS.get(c, re.escape(c)) for c in value)
    return body


def _needles(value: str, written: str | None, entity_type: str) -> list[str]:
    """The lower-cased plain spellings to look for, the value first."""
    out: list[str] = []
    seen: set[str] = set()
    for n in (value.lower(), (written or "").lower()):
        if len(n) >= _MIN_VALUE_LENGTH and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _whole_token(low: str, needle: str, idx: int, end: int) -> bool:
    """A needle that starts/ends with an alphanumeric must not be glued to one
    in the text: "APT2" is not in "APT28", "1.2.3.4" not in "11.2.3.40".  A
    needle starting/ending with punctuation (a defanged "[.]") constrains
    nothing on that side."""
    if needle[0].isalnum() and idx > 0 and continues_a_word(low[idx - 1]):
        return False
    if needle[-1].isalnum() and end < len(low) and continues_a_word(low[end]):
        return False
    return True


class MentionIndex:
    """One lowered view of the report text, with the offset map back to the
    original and the sentence bounds — built once per document, not per
    entity, so locating hundreds of entities stays one pass over the text.

    Each view is built when it is first read (#1411): a caller makes one index
    before its loop, and it costs nothing when the loop locates no name.  It
    holds the text, so it lives as long as the loop, never in a module cache."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._heads: dict[int, tuple[str, int]] = {}

    @cached_property
    def _lowered(self) -> tuple[str, list[int]]:
        return _lower_with_map(self.text)

    @property
    def low(self) -> str:
        """The text in lower case."""
        return self._lowered[0]

    @property
    def imap(self) -> list[int]:
        """For each character of `low`, its offset in the text."""
        return self._lowered[1]

    @cached_property
    def bounds(self) -> list[tuple[int, int]]:
        """The start and end of each sentence of the text."""
        return sentence_bounds(self.text)

    def spans(self, value: str, *, entity_type: str = "", written: str | None = None,
              limit: int = MENTION_CAP) -> list[tuple[int, int]]:
        """Every whole-token occurrence of `value` (and its defanged/written
        spellings) in the ORIGINAL coordinates, sorted and deduplicated.  A
        URL's path must be written with the same case (#1421).
        The scan is one pass per spelling — `str.find`/a flat re2 pattern —
        so it stays linear in the text however many occurrences there are;
        the cap bounds what is STORED (spans_to_mentions), not the scan."""
        if not self.text or not value or len(value) < _MIN_VALUE_LENGTH:
            return []
        found: dict[tuple[int, int], None] = {}
        tail = cased_tail(value)
        # Defangable values (domain/url/email/ip) match through a character-class
        # pattern, so any mixed defanged spelling is found; a wrapped hash adds
        # `\s*` between its characters.  Both are flat literal runs — linear.
        patterns: list = []
        if entity_type in _DEFANGABLE_TYPES:
            patterns.append(compile_pattern(_needle_pattern(value), re.IGNORECASE))
            if written and written.lower() != value.lower():
                patterns.append(compile_pattern(_needle_pattern(written), re.IGNORECASE))
        if entity_type in _HASH_TYPES and len(value) >= 8 and all(c in "0123456789abcdef" for c in value.lower()):
            patterns.append(compile_pattern(r"\s*".join(re.escape(c) for c in value.lower())))
        if patterns:
            for pattern in patterns:
                for m in pattern.finditer(self.low):
                    idx, end = m.span()
                    if not _whole_token(self.low, value, idx, end):
                        continue
                    span = (self.imap[idx], self.imap[end - 1] + 1)
                    if writes_tail(self.text[span[0]:span[1]], tail):
                        found[span] = None
            return sorted(found)
        # Plain value (and written form): one C-speed find per spelling.
        for needle in _needles(value, written, entity_type):
            pos = 0
            while True:
                idx = self.low.find(needle, pos)
                if idx == -1:
                    break
                end = idx + len(needle)
                span = (self.imap[idx], self.imap[end - 1] + 1)
                if _whole_token(self.low, needle, idx, end) and writes_tail(self.text[span[0]:span[1]], tail):
                    found[span] = None
                pos = idx + 1
        return sorted(found)

    def sentence_of(self, start: int, end: int) -> str:
        """The sentence of the original text containing [start, end), collapsed
        to one line and cut to _MENTION_SENTENCE_MAX.  A list without full stops
        is one long sentence: when the cut would leave the value out, the excerpt
        is taken around the value instead of from the start of the list."""
        idx = sentence_index_of(Span(start=start, end=end, coverage=1.0, exact=True), self.bounds)
        if idx is None:
            return ""
        head, cut = self._head(idx)
        end = min(end, self.bounds[idx][1])      # a passage may run over several sentences
        if end <= cut:
            return head
        return _excerpt_around(self.text, *self.bounds[idx], start, end, _MENTION_SENTENCE_MAX)

    def whole_sentence(self, start: int) -> str:
        """The whole sentence holding the offset `start`, on one line and never cut; empty
        when it is longer than _WHOLE_SENTENCE_MAX, as a list without full stops is."""
        idx = sentence_index_of(Span(start=start, end=start + 1, coverage=1.0, exact=True), self.bounds)
        if idx is None or self.bounds[idx][1] - self.bounds[idx][0] > _WHOLE_SENTENCE_MAX:
            return ""
        return collapse_whitespace(self.text[slice(*self.bounds[idx])])

    def _head(self, idx: int) -> tuple[str, int]:
        """The start of a sentence, cut, and the offset in the text where it is cut.
        Kept per sentence: every indicator of a list asks for the same one."""
        known = self._heads.get(idx)
        if known is None:
            s, e = self.bounds[idx]
            sentence = collapse_whitespace(self.text[s:e])
            cut = e
            if len(sentence) > _MENTION_SENTENCE_MAX:
                # The collapsed sentence holds one space for each run of blanks.
                kept, cut = 0, s
                while kept < _MENTION_SENTENCE_MAX:
                    blank = self.text[cut].isspace()
                    cut += 1
                    while blank and self.text[cut].isspace():
                        cut += 1
                    kept += 1
            known = self._heads[idx] = (_clip(sentence, _MENTION_SENTENCE_MAX), cut)
        return known


def spans_to_mentions(index: MentionIndex, spans: Sequence[tuple[int, int]], *,
                      limit: int = MENTION_CAP) -> tuple[list[Mention], int]:
    """Spans → Mention objects with their sentence, deduplicated and capped at
    `limit`.  Returns (mentions, dropped) — `dropped` > 0 is the signal that
    the entity has more mentions than the cap (#966)."""
    seen: set[tuple[int, int]] = set()
    out: list[Mention] = []
    dropped = 0
    for start, end in spans:
        if (start, end) in seen:
            continue
        seen.add((start, end))
        if len(out) >= limit:
            dropped += 1
            continue
        out.append(Mention(start=start, end=end, sentence=index.sentence_of(start, end)))
    return out, dropped


def _written_as_a_name(form: str, names: Collection[str]) -> bool:
    """Is this occurrence written like the name the model tagged, and not like the ordinary word of the same
    letters ("play" for the ransomware Play, "us" for the US)?  `names`: the forms the model tagged."""
    if form in names or not any(n[:1].isupper() for n in names):
        return True
    if all(len(n) <= _ACRONYM_LENGTH and n.isupper() for n in names):
        return False            # "Us" opens a sentence, "US" is the country
    return not form[:1].islower()


def locate_mentions(text: str, entities: Sequence[RawEntity], *,
                    limit: int = MENTION_CAP) -> dict[str, int]:
    """Fill `mentions` by locating each entity's value in the ORIGINAL report text.

    An entity of a model (CyNER, GLiNER) keeps the spans its model tagged and gets the other
    occurrences of its value, which the model did not tag.  A mention that could not be placed in the
    document goes once the value is found there: it is one of these occurrences.  An entity of
    another extractor that recorded its spans (the gazetteer) is left as it is.

    Returns {"<type>:<value lower>": dropped} for the entities whose mention
    list hit the cap, and logs each truncation — never silent.
    """
    if not text or not entities:
        return {}
    index = MentionIndex(text)
    truncated: dict[str, int] = {}
    for e in entities:
        if e.mentions and e.source not in _MODEL_SOURCES:
            continue
        etype = e.entity_type.value if hasattr(e.entity_type, "value") else str(e.entity_type)
        spans = index.spans(e.value, entity_type=etype, written=getattr(e, "written", None),
                            limit=limit)
        tagged = [(m.start, m.end) for m in e.mentions
                  if m.mapped and m.start is not None and m.end is not None]
        if e.mentions:
            names = {e.value, *(text[start:end] for start, end in tagged)}
            spans = [s for s in spans if _written_as_a_name(text[s[0]:s[1]], names)]
            if not spans and not tagged:
                continue        # nothing found: a mention that could not be placed stays
        mentions, dropped = spans_to_mentions(index, sorted({*spans, *tagged}), limit=limit)
        e.mentions = mentions
        if dropped:
            key = f"{etype}:{e.value.lower()}"
            truncated[key] = dropped
            logger.warning("[mentions] %s has %d more occurrences than the cap %d — truncated",
                           key, dropped, limit)
    return truncated


def entity_mentions(text: str, value: str, *, entity_type: str = "",
                    written: str | None = None, quote: str | None = None,
                    limit: int = MENTION_CAP, index: MentionIndex | None = None) -> list[Mention]:
    """The mentions of ONE entity (value) in `text`: every whole-token
    occurrence of the value (and its written/defanged spellings).  When the
    value is nowhere in the text but a verbatim `quote` is locatable (the LLM's
    citation, evidence_span.locate), the quote's span is the mention — a
    paraphrased name still gets its proof.  No citation, no occurrence:
    an empty list, the "no proof" state (#966).

    `index`: the index of `text`, for a caller that locates several names in it
    (#1411).  An index of another text is not used."""
    if not text or not value:
        return []
    if index is None or index.text != text:
        index = MentionIndex(text)
    spans = index.spans(value, entity_type=entity_type, written=written, limit=limit)
    mentions, _dropped = spans_to_mentions(index, spans, limit=limit)
    if not mentions and quote:
        try:
            span = locate(quote, text)
        except Exception as exc:  # locating must never fail the caller
            logger.warning("[mentions] %s: the cited quote could not be located (%s: %s), "
                           "no mention kept", value, type(exc).__name__, exc)
            span = None
        if span is not None:
            mentions = [Mention(start=span.start, end=span.end,
                                sentence=index.sentence_of(span.start, span.end))]
    return mentions


def absent_from_quote(name: str, quote: str | None) -> str | None:
    """What the review card says when the sentence a model quoted for `name` does not contain it (#966).

    None when it does, or without a quote.  Case, spaces and punctuation are ignored ("APT 28" is
    "APT28"), so a sentence that holds the name inside a longer word is not reported either."""
    needle = "".join(c for c in unicodedata.normalize("NFKC", name).casefold() if c.isalnum())
    sentence = collapse_whitespace(quote or "")
    if not needle or not sentence:
        return None
    if needle in "".join(c for c in unicodedata.normalize("NFKC", sentence).casefold() if c.isalnum()):
        return None
    shown = sentence if len(sentence) <= _QUOTE_SHOWN else sentence[:_QUOTE_SHOWN].rstrip() + "…"
    return f"The sentence the model quoted for this name does not contain it: “{shown}”"


def export_mentions() -> bool:
    """Do the objects of the bundle carry `x_ctiparsor_mentions` (STIX_MENTIONS, on by default)?
    The application keeps the positions either way."""
    return env_bool("STIX_MENTIONS", default=True)


def mentions_to_json(mentions: Sequence[Mention]) -> str | None:
    """The `entities.mentions_json` column: a JSON list of {start,end,sentence,
    mapped}, or NULL when the entity has no mention (#966)."""
    if not mentions:
        return None
    return json.dumps([m.model_dump() for m in mentions], ensure_ascii=False)


def mentions_from_json(raw: str | None) -> list[Mention]:
    """Read `entities.mentions_json` back.  NULL, unreadable JSON or entries
    the model refuses give what could be read — a stored mention never fails
    a job."""
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    out: list[Mention] = []
    for item in data:
        try:
            out.append(Mention.model_validate(item))
        except ValueError:
            continue
    return out
