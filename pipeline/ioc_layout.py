"""What the page says about the threat an observable belongs to (#1144).

In a report the link between a hash and a malware is often the page itself: a row
"hash, malware", or a list under a title that names one threat.  No sentence states it.
This module reads that link with rules only, no model call, and keeps the words that
hold it:

- `sentence`  one sentence of the report holds the observable and names the threat;
- `row`       one line of a table or of a list does, or one entry written on several lines and
              closed by the name in parentheses ("<md5>", "<sha256> sc.sh", "(OrcShred)");
- `title`     the line is a row of observables, and the short title above it names the threat.

Two questions are answered from the same index:

- `deduce(value)`: the ONE threat a row or a title gives the observable, or why none is
  given.  Nothing is deduced from a sentence, nor from a row or a title that names several
  threats, nor from a name that only stands inside a value (`nikowiper.exe`);
- `support(value, threat)`: the words that link an observable to a threat somebody else
  named (the language model), or None.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from pipeline.evidence_span import sentence_bounds
from pipeline.ioc_role import ReportContext, heading_title

SENTENCE = "sentence"
ROW = "row"
TITLE = "title"

#: Why no threat is deduced for an observable.
SEVERAL_THREATS = "several_threats"      # its row, or the title above it, names more than one
CONFLICTING_ROWS = "conflicting_rows"    # two of its rows (or titles) name two different threats
NAME_IN_VALUE = "name_in_value"          # the only name on its row is part of a value
NO_THREAT = "no_threat"                  # neither its rows nor their title name a threat
NOT_FOUND = "not_found"                  # the report does not hold the value as a whole word

_MAX_ROW_CHARS = 1_000
_MAX_SENTENCE_CHARS = 1_000
#: A sentence cut by the width of the page.  More lines is a table or a rule the sentence splitter read as one.
_MAX_SENTENCE_LINES = 4
_MAX_TITLE_CHARS = 80
_MAX_TITLE_WORDS = 8
#: The words a line may hold beside its observables and its threat, and still be a row.
_MAX_ROW_WORDS = 5
_MIN_NAME_CHARS = 3
#: The lines of one entry (a hash per line, the file name, the threat).
_MAX_ENTRY_LINES = 6
_LABEL = re.compile(r"\(([^()]{3,80})\)\s*$")

_WORD = re.compile(r"[^\W\d_]{2,}")
#: A caption is the title of the table under it.
_CAPTION = re.compile(r"(?:table|tableau|appendix|annex|annexe)\s+[\dA-Z]{1,3}\b", re.IGNORECASE)
#: Code, not a table: the strings of a YARA rule, an assignment.
_CODE = re.compile(r"""^\s*[$\w.]+\s*\+?=\s*["'{\d]""")
#: A line of prose, however short: "The sample <md5> was dropped by WellMess."
_PROSE = re.compile(r"\b(?:is|are|was|were|be|been|has|have|had|by|that|which|est|sont|était|étaient|par|qui)\b",
                    re.IGNORECASE)
#: Words that deny ("is not linked to WellMess"): a line or a sentence that holds one is no evidence of a link.
_DENIES = re.compile(r"\b(?:not|never|neither|nor|cannot|unrelated|"
                     r"no (?:longer|link|evidence|relation(?:ship)?|connection|indication)|"
                     r"ne|n['’]est|pas|aucune?|jamais|sans (?:lien|rapport))\b|n['’]t\b", re.IGNORECASE)
_COLON_SPACE = re.compile(r":(?=\s)")
_HEX = re.compile(r"[0-9a-fA-F]{32,128}")
#: A run without a space longer than this around a name is a value; reading it whole for each name is quadratic.
_MAX_WORD_CHARS = 300
_SPACES = frozenset(" \t\r\n|")
#: What a word holds when it is a path, a file name, a host or an address.
_VALUE_CHARS = frozenset("./\\_@=%:")


@dataclass(frozen=True)
class Support:
    """The words of the report that link one observable to one threat."""
    ioc_value: str
    threat: str
    basis: str
    text: str
    start: int


@dataclass(frozen=True)
class Abstention:
    """Why no threat is deduced for one observable, with the line that decided it."""
    ioc_value: str
    reason: str
    threats: tuple[str, ...] = ()
    text: str = ""
    start: int | None = None


@dataclass
class _Line:
    start: int
    end: int
    threats: tuple[str, ...] = ()       # named as a word, in the order of the line
    in_value: tuple[str, ...] = ()      # named only inside a value
    observables: list[tuple[int, int]] = field(default_factory=list)


def _is_part_of_a_value(text: str, start: int, end: int) -> bool:
    """Is the name at [start, end) a piece of a longer value: a file name, a path, a URL, an address?

    Read on the whole word, spaces to spaces, without the punctuation around it: "NIKOWIPER: hashes" and
    "NEARMISS/SDELETE" name a threat; "nikowiper.exe" and "https://host/nikowiper" do not."""
    lo, hi = start, end
    first, last = max(0, start - _MAX_WORD_CHARS), min(len(text), end + _MAX_WORD_CHARS)
    while lo > first and text[lo - 1] not in _SPACES:
        lo -= 1
    while hi < last and text[hi] not in _SPACES:
        hi += 1
    if start - lo == _MAX_WORD_CHARS or hi - end == _MAX_WORD_CHARS:
        return True
    word = text[lo:hi].strip("()[]{}<>\"'“”‘’*`,;:.!?")
    if not any(c in _VALUE_CHARS for c in word):
        return False
    parts = word.casefold().split("/")
    names_only = all(parts) and not any(c in _VALUE_CHARS for part in parts for c in part)
    return not (names_only and text[start:end].casefold() in parts)


class IocLayout:
    """The rows and the titles of one report, for the observables and the threats it names.

    `threats` gives, for each name a relationship would use, the spellings the report may
    write it with (its aliases).  Two names that share a spelling are one threat on a line
    only when they are the same name: an ambiguous alias counts as several threats.
    """

    def __init__(self, text: str, observables: Iterable[str], threats: Mapping[str, Iterable[str]]) -> None:
        self.text = text
        self._values = [v for v in dict.fromkeys(observables) if v]
        # "<hash>: WellMess" holds the hash: ReportContext reads a ":" as part of a word, whatever follows it.
        self._ctx = ReportContext(_COLON_SPACE.sub(";", text))
        self._ctx.index_values(self._values)
        self._sentences = sentence_bounds(self._ctx.text)
        self._sentence_starts = [start for start, _ in self._sentences]
        self._starts: list[int] = []
        self._lines: list[_Line] = []
        pos = 0
        for raw in text.splitlines(keepends=True):
            self._starts.append(pos)
            self._lines.append(_Line(pos, pos + len(raw.rstrip("\r\n"))))
            pos += len(raw)
        self._find_threats(threats)
        for value in self._values:
            for at in self._ctx.mention_positions(value):
                line = self._lines[self._line_of(at)]
                end = min(line.end, at + len(value))
                while end < line.end and text[end] not in " \t|,;":      # a defanged value is longer than `value`
                    end += 1
                line.observables.append((at, end))
        self._titles = self._titles_of_rows()

    # ── the index ───────────────────────────────────────────────────────────
    def _line_of(self, pos: int) -> int:
        return max(0, bisect_right(self._starts, pos) - 1)

    def _find_threats(self, threats: Mapping[str, Iterable[str]]) -> None:
        names: dict[str, list[str]] = {}
        values = {v.casefold() for v in self._values}
        for name, spellings in threats.items():
            for spelling in (name, *spellings):
                key = " ".join(spelling.split()).casefold()
                # "DynoWiper 835b0d87…" is a row read as a name.
                if _HEX.search(key) or any(word in values for word in key.split()):
                    continue
                if len(key) >= _MIN_NAME_CHARS and name not in names.setdefault(key, []):
                    names[key].append(name)
        self._names: dict[str, tuple[str, ...]] = {key: tuple(found) for key, found in names.items() if found}
        self._pattern: re.Pattern[str] | None = None
        if self._names:
            # The longest first: "Black Basta" before "Black".
            alternatives = "|".join(re.escape(k).replace(r"\ ", r"[ \t]+")
                                    for k in sorted(self._names, key=len, reverse=True))
            self._pattern = re.compile(rf"(?<!\w)(?:{alternatives})(?!\w)", re.IGNORECASE)
        for line in self._lines:
            line.threats, line.in_value = self._threats_in(line.start, line.end)

    def _threats_in(self, start: int, end: int) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """The threats named between two offsets: as a word, and only inside a value."""
        if self._pattern is None:
            return (), ()
        named: dict[str, None] = {}
        inside: dict[str, None] = {}
        for match in self._pattern.finditer(self.text, start, end):
            where = inside if _is_part_of_a_value(self.text, match.start(), match.end()) else named
            for name in self._names.get(" ".join(match.group().split()).casefold(), ()):
                where[name] = None
        return tuple(named), tuple(n for n in inside if n not in named)

    # ── rows and titles ─────────────────────────────────────────────────────
    def _words_beside(self, line: _Line) -> int:
        """The words of a line that belong to no observable and to no threat name."""
        chars = list(self.text[line.start:line.end])
        for start, end in line.observables:
            chars[start - line.start:end - line.start] = " " * (end - start)
        rest = "".join(chars)
        if self._pattern is not None:
            rest = self._pattern.sub(" ", rest)
        return len(_WORD.findall(rest))

    def _is_row(self, line: _Line) -> bool:
        """Is this line a table row or a list line, and not a sentence?"""
        text = self.text[line.start:line.end]
        if not line.observables or len(text) > _MAX_ROW_CHARS or _CODE.match(text):
            return False
        if text.count("|") >= 2 or "\t" in text.strip():
            return True
        return self._words_beside(line) <= _MAX_ROW_WORDS and not _PROSE.search(text)

    def _titles_of_rows(self) -> dict[int, _Line]:
        """For each row, by line number, the short title it stands under: the nearest one above, with only rows,
        blank lines and short lines (the header of a table, a page number) between."""
        out: dict[int, _Line] = {}
        current: _Line | None = None
        for i, line in enumerate(self._lines):
            text = self._text_of(line)
            if not text:
                continue
            if self._is_row(line):
                if current is not None:
                    out[i] = current
                continue
            title = text if _CAPTION.match(text) else heading_title(text)
            if title is not None:
                short = len(text) <= _MAX_TITLE_CHARS and len(title.split()) <= _MAX_TITLE_WORDS
                current = line if short else None
            elif line.threats or self._words_beside(line) > _MAX_ROW_WORDS:
                current = None
        return out

    def _label_below(self, index: int) -> _Line | None:
        """The line that closes the entry line `index` belongs to with a name in parentheses.

        An entry describes one file: it holds at most one hash of each length, so a second MD5 starts the next
        entry and the name below it is not about this line."""
        seen: set[int] = set()
        for i in range(index, min(len(self._lines), index + 1 + _MAX_ENTRY_LINES)):
            line = self._lines[i]
            text = self._text_of(line)
            lengths = {len(h) for h in _HEX.findall(text)}
            if not text or len(text) > _MAX_ROW_CHARS or (lengths & seen):
                return None
            seen |= lengths
            closed = _LABEL.search(text)
            if closed and line.threats:
                at = line.start + self.text[line.start:line.end].rindex(closed.group(1))
                named = self._threats_in(at, at + len(closed.group(1)))[0]
                if named and self._words_beside(line) <= _MAX_ROW_WORDS:
                    return line
            if line.threats or heading_title(text) is not None or self._words_beside(line) > _MAX_ROW_WORDS:
                return None
        return None

    def _source_of(self, index: int) -> tuple[str, _Line] | None:
        """The line that names the threats of the row at `index`, and what it is: the row itself, the name that
        closes its entry, or the title above it.  None when that line denies something."""
        source = self._naming_line(index)
        return None if source is None or _DENIES.search(self._text_of(source[1])) else source

    def _naming_line(self, index: int) -> tuple[str, _Line] | None:
        line = self._lines[index]
        if line.threats:
            return ROW, line
        label = self._label_below(index)
        if label is not None:
            return ROW, label
        title = self._titles.get(index)
        return (TITLE, title) if title is not None and title.threats else None

    def line_number(self, pos: int) -> int:
        """The 1-based number of the line that holds this offset."""
        return self._line_of(pos) + 1

    def _sentence_at(self, pos: int) -> tuple[int, int]:
        """The bounds of the sentence that holds this offset."""
        at = bisect_right(self._sentence_starts, pos) - 1
        return self._sentences[at] if at >= 0 else (pos, pos)

    def _is_sentence(self, start: int, end: int) -> bool:
        written = self.text[start:end].strip().splitlines()
        return (end - start <= _MAX_SENTENCE_CHARS and len(written) <= _MAX_SENTENCE_LINES
                and all(line.strip() for line in written) and not any(_CODE.match(line) for line in written))

    def _text_of(self, line: _Line) -> str:
        return self.text[line.start:line.end].strip()

    # ── the two questions ───────────────────────────────────────────────────
    def deduce(self, value: str) -> Support | Abstention:
        """The one threat the rows of `value`, or the title above them, name."""
        found: dict[str, Support] = {}
        several: Abstention | None = None
        inside: Abstention | None = None
        positions = self._ctx.mention_positions(value)
        for at in positions:
            index = self._line_of(at)
            line = self._lines[index]
            if not self._is_row(line):
                continue
            if not line.threats and line.in_value and inside is None:
                inside = Abstention(value, NAME_IN_VALUE, line.in_value, self._text_of(line), line.start)
            answer = self._source_of(index)
            if answer is None:
                continue
            basis, source = answer
            named = tuple(dict.fromkeys((*source.threats, *source.in_value, *line.in_value)))
            if len(named) > 1:
                several = several or Abstention(value, SEVERAL_THREATS, named, self._text_of(source), source.start)
                continue
            threat = source.threats[0]
            found.setdefault(threat, Support(value, threat, basis, self._text_of(source), source.start))
        if len(found) > 1:
            first = next(iter(found.values()))
            return Abstention(value, CONFLICTING_ROWS, tuple(found), first.text, first.start)
        if found and several is None:
            return next(iter(found.values()))
        return several or inside or Abstention(value, NO_THREAT if positions else NOT_FOUND)

    def support(self, value: str, threat: str) -> Support | None:
        """The words that link `value` to `threat`: a sentence first, then a row, then the title above the row.

        The row or the title may name other threats: the link was made elsewhere, this only finds what shows it."""
        rows: Support | None = None
        titles: Support | None = None
        for at in self._ctx.mention_positions(value):
            index = self._line_of(at)
            line = self._lines[index]
            if not self._is_row(line):
                start, end = self._sentence_at(at)
                sentence = " ".join(self.text[start:end].split())
                if self._is_sentence(start, end) and threat in self._threats_in(start, end)[0] \
                        and not _DENIES.search(sentence):
                    return Support(value, threat, SENTENCE, sentence, start)
                continue
            answer = self._source_of(index)
            if answer is not None and threat in answer[1].threats:
                basis, source = answer
                here = Support(value, threat, basis, self._text_of(source), source.start)
                if basis == ROW:
                    rows = rows or here
                else:
                    titles = titles or here
        return rows or titles
