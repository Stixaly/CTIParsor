# pipeline/evidence_span.py
"""
Module to locate LLM-generated quotes within source text and return character
spans in the original coordinate system.
"""

import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass

# Word-level comparison for `stated_in`.  Both are a single character class or
# literal run — linear under stdlib `re`, which is used on purpose: re2's `\W`
# is ASCII-only, and a quote in Cyrillic would have no words at all.
_WORD = re.compile(r"[^\W_]+")
# A Markdown link's target, which converters leave in report text and a model
# leaves out of its quote: "[REvil](/threat-actors/revil)" quoted as "REvil".
# The closing parenthesis is optional: a quote cut short ends inside the URL.
_MD_LINK_TARGET = re.compile(r"\]\([^)\s]*\)?")

# A whole Markdown link, for `_normalise`: its text is kept, its brackets and
# target are not, so "[REvil](/threat-actors/revil)" reads as "REvil" — the
# form `words()` gives `stated_in` and the one a model quotes (#326).
_MD_LINK = re.compile(r"\[([^\[\]\n]*)\]\([^)\s]*\)?")

# A word that a justified PDF cuts at the end of a line: "com\u2011\npanies".  The three characters are the
# typographic hyphens a converter keeps there.  The ASCII one is not read: Stage 1 joins it on one line and
# keeps the hyphen (`_join_hyphen_linebreaks`), so nothing tells a cut word from a compound any more.
_CUT_WORD = re.compile(r"(?<=[^\W\d_])[\u2010\u2011\u00ad][ \t]*\r?\n[ \t]*(?=[^\W\d_])")
# What stands for that cut in the comparison forms.  The text does not say whether the hyphen belongs to a
# compound ("third-party") or only to the page ("com-panies"), so `_search` reads each cut both ways.
_CUT = "\x02"
_WORD_OR_CUT = re.compile(rf"[^\W_]+(?:{_CUT}[^\W_]+)*")


def _search(needle: str, text: str) -> tuple[int, int] | None:
    """Where `needle` is in `text`, two comparison forms: (start, end).  A cut in the text is nothing, a space
    or a hyphen, each cut on its own."""
    pos = text.find(needle)
    if pos != -1:
        return pos, pos + len(needle)
    if _CUT not in text:
        return None
    # One way to match at a given place: a cut always stands between two letters.
    m = re.search("".join(f"[{re.escape(c)}{_CUT}]" if c in " -" else f"{re.escape(c)}{_CUT}?" for c in needle), text)
    return (m.start(), m.end()) if m else None


# The separator the document-level verifier puts between the two sentences of
# one quote (stage3d_verify._VERIFY_SYSTEM_DOCUMENT).
QUOTE_JOIN = "[...]"

# Character substitutions PDF extraction introduces.  Each maps ONE source
# character to ONE replacement character, so normalising never shifts offsets —
# the index map below depends on that invariant.
_CHAR_MAP: dict[str, str] = {
    "’": "'",   # right single quote
    "‘": "'",   # left single quote
    "“": '"',   # left double quote
    "”": '"',   # right double quote
    "–": "-",   # en dash
    "—": "-",   # em dash
    "−": "-",         # minus sign
    # Written as escapes on purpose: as literal characters these are
    # indistinguishable in a diff and silently collapse into one duplicate key,
    # which is exactly what happened the first time this table was written.
    " ": " ",    # no-break space
    " ": " ",    # thin space
    " ": " ",    # narrow no-break space
    "​": " ",    # zero-width space
    " ": " ",    # figure space
}

# Ligatures are ONE character that must become TWO or more, so they cannot go in
# _CHAR_MAP without breaking the offset invariant.  They are handled by the
# index map, which records the original position of every emitted character.
_LIGATURES: dict[str, str] = {
    "ﬀ": "ff",
    "ﬁ": "fi",
    "ﬂ": "fl",
    "ﬃ": "ffi",
    "ﬄ": "ffl",
}



def _is_blank(char: str) -> bool:
    """Whitespace, or a space-like character _CHAR_MAP reads as one."""
    return char.isspace() or _CHAR_MAP.get(char) == " "

@dataclass(frozen=True)
class Span:
    """Represents a span of characters in the original text."""
    start: int          # offset into the ORIGINAL text, inclusive
    end: int            # offset into the ORIGINAL text, exclusive
    coverage: float     # fraction of the quote's words matched, 0.0..1.0
    exact: bool         # True when coverage >= 0.99


def _normalise(text: str) -> tuple[str, list[int]]:
    """
Normalise for comparison, keeping a map back to original offsets.

    Returns (normalised, index_map) where index_map[i] is the offset in the
    ORIGINAL text of the character normalised[i] — so a match found in the
    normalised string can be reported as a span of the text the caller passed in.
    """
    if not text:
        return "", []

    normalised_chars: list[str] = []
    index_map: list[int] = []

    # Offsets of the link syntax to leave out: each link's "[" and its "](...)".
    skip: dict[int, int] = {}            # start -> end (exclusive)
    for m in _MD_LINK.finditer(text):
        skip[m.start()] = m.start() + 1
        skip[m.end(1)] = m.end()
    cuts = {m.start(): m.end() for m in _CUT_WORD.finditer(text)}

    i = 0
    n = len(text)

    while i < n:
        if i in skip:
            i = skip[i]
            continue
        if i in cuts:
            normalised_chars.append(_CUT)
            index_map.append(i)
            i = cuts[i]
            continue
        char = text[i]

        if char in _LIGATURES:
            replacement = _LIGATURES[char]
            for c in replacement:
                normalised_chars.append(c)
                index_map.append(i)
            i += 1
        elif _is_blank(char):
            # ONE space for a run of blanks, the spaces _CHAR_MAP maps to " "
            # included: mapped one by one, "of  plain" became "of  plain"
            # and a quote written "of plain" was not found, in the worker (whose
            # technique then lost a grade) as in the evaluation.
            # No second one after a space already emitted: a Markdown link
            # left out between two blanks ("foo [](url) bar") is no gap (#909).
            if not normalised_chars or normalised_chars[-1] != " ":
                normalised_chars.append(" ")
                index_map.append(i)
            while i < n and _is_blank(text[i]) and i not in skip:
                i += 1
        elif char in _CHAR_MAP:
            normalised_chars.append(_CHAR_MAP[char])
            index_map.append(i)
            i += 1
        else:
            # `str.lower()` is NOT length-preserving: U+0130 (Turkish dotted I)
            # lowercases to two characters.  Appending that as one list element
            # made the joined string longer than index_map, so every `imap[...]`
            # after it named the wrong character and every span was shifted.
            # Emit each character against the SAME original index, exactly as
            # the ligature branch above does.
            for c in char.lower():
                normalised_chars.append(c)
                index_map.append(i)
            i += 1

    return "".join(normalised_chars), index_map


def _word_spans(normalised: str) -> list[tuple[int, int]]:
    """
    Splits normalized text into words separated by single spaces.
    Returns list of (start, end) offsets for each word.
    """
    spans: list[tuple[int, int]] = []
    if not normalised:
        return spans

    start = 0
    n = len(normalised)

    while start < n:
        # Skip spaces
        while start < n and normalised[start] == ' ':
            start += 1
        if start >= n:
            break

        end = start
        while end < n and normalised[end] != ' ':
            end += 1

        spans.append((start, end))
        start = end

    return spans


def locate(quote: str, text: str, *, min_coverage: float = 0.6) -> Span | None:
    """
Locate *quote* in *text*, returning a span in original coordinates.

    Returns None when nothing reaches *min_coverage*.  Quotes shorter than three
    words are refused outright: a one- or two-word fragment matches almost
    anywhere and would make the span meaningless.
    """
    # a) Guards
    if not isinstance(quote, str) or not isinstance(text, str):
        return None
    if not quote or not text:
        return None
    if QUOTE_JOIN in quote:
        return _locate_joined(quote, text, min_coverage)

    # Normalize
    nq, _ = _normalise(quote)
    nt, imap = _normalise(text)

    # Edge whitespace carries no information, and leaving it in makes
    # `nq.split(' ')` below produce empty words that inflate the coverage.
    # `_normalise` emits only the ordinary space as a separator, so stripping
    # that one character is exact.
    nq = nq.strip(" ")

    # Check word count of quote
    q_words = _word_spans(nq)
    total_mots = len(q_words)

    if total_mots < 3:
        return None

    # c) Exact match
    whole = _search(nq, nt)
    if whole:
        start_orig = imap[whole[0]]
        end_orig = imap[whole[1] - 1] + 1
        # Bound by text length
        end_orig = min(end_orig, len(text))
        return Span(start=start_orig, end=end_orig, coverage=1.0, exact=True)

    # d) Longest prefix — binary search on the number of words.
    #
    # The words come from `q_words`, NOT from `nq.split(' ')`.  Splitting
    # yielded an empty leading/trailing word whenever the normalised quote had
    # edge whitespace, so `len(nq_words)` exceeded `total_mots` and the two
    # binary searches indexed different words than the coverage was computed
    # against — a quote with a hallucinated final word reported coverage 1.0.
    nq_words = [nq[s:e] for s, e in q_words]

    def find_prefix_span(k: int) -> Span | None:
        if k <= 0:
            return None
        prefix_str = ' '.join(nq_words[:k])
        at = _search(prefix_str, nt)
        if at is None:
            return None
        start_orig = imap[at[0]]
        end_orig = imap[at[1] - 1] + 1
        end_orig = min(end_orig, len(text))
        return Span(start=start_orig, end=end_orig, coverage=k / total_mots, exact=False)

    def find_suffix_span(k: int) -> Span | None:
        if k <= 0:
            return None
        suffix_str = ' '.join(nq_words[-k:])
        at = _search(suffix_str, nt)
        if at is None:
            return None
        start_orig = imap[at[0]]
        end_orig = imap[at[1] - 1] + 1
        end_orig = min(end_orig, len(text))
        return Span(start=start_orig, end=end_orig, coverage=k / total_mots, exact=False)

    # Binary search for largest k in [1, total_mots] such that prefix exists
    # Note: if k works, k-1 might not? No, if a string of k words is found,
    # the string of k-1 words (prefix) is a substring of it, so it must be found.
    # So the predicate "prefix of length k is found" is monotonic: True for small k, False for large k.

    lo, hi = 1, total_mots
    best_k = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if find_prefix_span(mid) is not None:
            best_k = mid
            lo = mid + 1
        else:
            hi = mid - 1

    if best_k > 0:
        span = find_prefix_span(best_k)
        if span and span.coverage >= min_coverage:
            return span

    # e) Longest suffix
    lo, hi = 1, total_mots
    best_k = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if find_suffix_span(mid) is not None:
            best_k = mid
            lo = mid + 1
        else:
            hi = mid - 1

    if best_k > 0:
        span = find_suffix_span(best_k)
        if span and span.coverage >= min_coverage:
            return span

    # f) None
    return None


def _locate_joined(quote: str, text: str, min_coverage: float) -> Span | None:
    """A quote made of sentences joined by QUOTE_JOIN, which no text holds as
    written: each part is located on its own and the span runs from the first
    to the last one found (#326).  The coverage counts the words of every part,
    the ones of a part not found included."""
    parts = [p for p in (part.strip() for part in quote.split(QUOTE_JOIN)) if p]
    found: list[Span] = []
    matched = 0.0
    total = 0
    for part in parts:
        n_words = len(_word_spans(_normalise(part)[0].strip(" ")))
        total += n_words
        span = locate(part, text, min_coverage=min_coverage)
        if span is not None:
            found.append(span)
            matched += span.coverage * n_words
    if not found or not total:
        return None
    coverage = matched / total
    if coverage < min_coverage:
        return None
    return Span(start=min(sp.start for sp in found), end=max(sp.end for sp in found),
                coverage=coverage, exact=coverage >= 0.99 and all(sp.exact for sp in found))


def sentence_index_of(span: Span, sentence_bounds: list[tuple[int, int]]) -> int | None:
    """
    Finds the index of the sentence containing the span's start offset.
    """
    if not sentence_bounds:
        return None

    starts = [b[0] for b in sentence_bounds]

    # bisect_right returns the insertion point.
    # We want the last start <= span.start.
    # bisect_right(starts, span.start) gives index of first element > span.start.
    # So the candidate is at index - 1.

    idx = bisect_right(starts, span.start) - 1

    if idx < 0:
        return None

    # Check if span.start is within [start, end)
    s_start, s_end = sentence_bounds[idx]
    if s_start <= span.start < s_end:
        return idx

    return None


def sentence_bounds(text: str) -> list[tuple[int, int]]:
    """
    Splits text into sentences and returns their (start, end) offsets.
    Separators: . ! ? followed by whitespace, or a blank line (which may hold
    spaces, tabs or a CR, #506).  Each span is `text[start:end]` exactly, with no
    blank at either end.
    """
    if not text:
        return []

    bounds = []
    # Regex to find sentence endings
    # Matches . ! ? followed by whitespace, or \n\n
    # We want to split on these.

    # Let's iterate manually to be safe and precise with offsets.
    n = len(text)
    # The first span starts on its text, not on the blanks before it (#506).
    start = 0
    while start < n and text[start].isspace():
        start += 1
    i = start

    while i < n:
        # Terminal punctuation followed by whitespace ends a sentence.  The
        # punctuation belongs to the span; the whitespace after it does not.
        if text[i] in ".!?" and (i + 1 < n and text[i + 1].isspace()):
            if text[start:i + 1].strip():
                bounds.append((start, i + 1))
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            start = j
            i = j
        # A blank line ends a sentence too: headings, bullet lists and IoC
        # tables in CTI reports carry no terminal punctuation at all, and
        # without this every such block would fuse into its neighbour.  The
        # newlines are the separator, so the span stops before them.  A blank
        # line may hold spaces or tabs (#506), and every blank after the break
        # is skipped, so the next span starts on its text.
        elif text[i] == '\n':
            k = i + 1
            while k < n and text[k] in " \t\r":
                k += 1
            if k < n and text[k] == '\n':
                if text[start:i].strip():
                    bounds.append((start, _strip_end(text, start, i)))
                while k < n and text[k].isspace():
                    k += 1
                start = k
                i = k
            else:
                i += 1
        else:
            i += 1

    # Handle last fragment
    if start < n:
        fragment = text[start:n]
        if fragment.strip():
            bounds.append((start, _strip_end(text, start, n)))

    return bounds


def _strip_end(text: str, start: int, end: int) -> int:
    """`end`, moved back over the blanks that end `text[start:end]` (#506): a
    span is its sentence, so `text[start:end]` never ends in a newline or space."""
    while end > start and text[end - 1].isspace():
        end -= 1
    return end


def words(text: str) -> str:
    """`text` as its words, lower-cased, one space apart and one on each side.

    Punctuation, Markdown emphasis, table pipes and link targets are not words,
    so a quote that leaves them out still matches: the four dev-run quotes an
    exact comparison missed were `**Filename**:` quoted as `Filename:`, a
    linked name, a table row and a "Corp.Ltd." line break.

    The text is folded with NFKC first, like `locate` folds it through
    `_LIGATURES`/`_normalise`: a ligature ("ﬁ" U+FB01) is a letter, so without
    the fold it stays inside the word, and a decomposed accent (NFD "e" + U+0301)
    is not a word character, so it splits the word — an LLM quote written in
    plain letters never matched a PDF word, and the citation was judged "not
    found" (#1252).  The fold is safe here because `words()` is a comparison
    form: no offset comes out of it.

    A word that the PDF cuts at the end of a line keeps the mark of the cut
    between its two parts, for `_search` to read it both ways (#1759).
    """
    marked = _CUT_WORD.sub(_CUT, _MD_LINK_TARGET.sub("]", text))
    return " " + " ".join(_WORD_OR_CUT.findall(unicodedata.normalize("NFKC", marked).lower())) + " "


def stated_in(quote: str, text_words: str, *, min_words: int = 3) -> bool:
    """Is every part of `quote` in the text, word for word?

    `text_words` is `words(text)`, computed once by the caller.  A quote's parts
    are its sentences joined by QUOTE_JOIN; each must appear on its own.  Fewer
    than `min_words` words in all is no quote: a word or two matches almost
    anywhere (see `locate`).
    """
    # A quote that copies the cut is read with its parts apart: the text has that reading.
    parts = [words(p).replace(_CUT, " ") for p in quote.split(QUOTE_JOIN)]
    parts = [p for p in parts if p.strip()]
    if sum(len(p.split()) for p in parts) < min_words:
        return False
    return all(_search(p, text_words) for p in parts)
