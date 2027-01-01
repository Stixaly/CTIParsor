"""The role an observable plays in the sentence that cites it (#958, part 1: rules).

An Indicator is a detection: a consumer that loads the bundle alerts on it.
A report does not only cite the attacker's values — it names the victim's
mail server, a public service the malware abuses to test its connectivity, a
domain a researcher sinkholed, a link to the analysis it summarises. Stage 2
extracts every one of them, and `pipeline/benign.py` already refuses what
lists recognise (a non-routable address, a popular domain, a vendor's site).
What is left depends on the words around the mention, and nothing read them.

This module decides the role of one observable from its own context — the
sentences that cite it and the title of the section they are in — with rules
only, no model call (the LLM question with citation is the ticket's part 2):

- `malicious`          — C2, payload, exfiltration, phishing: an Indicator;
- `victim`             — the target's own address, host, account: no Indicator;
- `legitimate_abused`  — a public service the attacker diverts: no Indicator;
- `neutralized`        — sinkholed, seized, taken down: no Indicator;
- `reference`          — a reference link or an analysis tool's page: no Indicator;
- `undetermined`       — a `target*` that governs another noun of the sentence
                          (#1196), or the part 2 question; goes to review.

The lists still decide first (`benign_reason` runs before this module at
Stage 4), then these context rules — the same order the state of the art
recommends (list filter, then model; see the #958 comment of 2026-11-16).

Every rule is built so that a wrong firing costs a false hold, never a lost
detection (the gravest error in this direction, #958): the mention is searched
with word boundaries and ALL its occurrences are evaluated, and the most
malicious role wins (`malicious` beats everything); a malicious keyword in the
window beats a softer role in the same window; a negated keyword ("was NOT
sinkholed", "no longer seized", "not a victim") does not fire; a keyword that
must stand before the value ("the victim's X") does not fire when the value's
position is unknown; the window is cut at the mention's line, so a bullet list
or table row does not lend its neighbour's words. When no rule fires the role
stays `malicious`, which is today's behaviour.

The mention is located in the report text (Stage 4 gets `report_text`; Stage 2
keeps the citing sentence in the entity's `context`), defang-tolerant, with an
index of the values built in ONE pass over the text (`index_values`), so Stage
2 and Stage 4 stay linear on an appendix of thousands of IoCs
(tests/test_stage2_performance.py).  `IOC_ROLE_FILTER=false` turns this off.
"""
from __future__ import annotations

import re
import string
from bisect import bisect_right
from collections.abc import Collection
from dataclasses import dataclass

from models.schemas import EntityType, RawEntity
from pipeline import evidence_span
from pipeline.env_flags import env_bool
from pipeline.regex_safety import PY_WHITESPACE as _WS
from pipeline.regex_safety import compile_pattern as _compile_pattern
from pipeline.url_case import cased_tail, fold, writes_tail

# The roles, as they are recorded in the mapping ledger (`role` / `role_reason`).
MALICIOUS = "malicious"
VICTIM = "victim"
LEGITIMATE_ABUSED = "legitimate_abused"
NEUTRALIZED = "neutralized"
REFERENCE = "reference"
UNDETERMINED = "undetermined"

ROLES = (MALICIOUS, VICTIM, LEGITIMATE_ABUSED, NEUTRALIZED, REFERENCE, UNDETERMINED)
NON_MALICIOUS_ROLES = frozenset({VICTIM, LEGITIMATE_ABUSED, NEUTRALIZED, REFERENCE, UNDETERMINED})

# The most malicious role wins when one value is cited several times with
# contradictory roles ("See evil.com" in References, "C2 evil.com beacons" in
# IOCs → malicious: never lose a true IoC to one softer mention).
_ROLE_RANK = {MALICIOUS: 6, LEGITIMATE_ABUSED: 5, NEUTRALIZED: 4, VICTIM: 3,
              REFERENCE: 2, UNDETERMINED: 1}

# The entity types that are technical observables — the same set Stage 4 maps
# to SCOs and Indicators (`_OBSERVABLE_IOC_TYPES` there is this one).
OBSERVABLE_IOC_TYPES: frozenset[EntityType] = frozenset({
    EntityType.IPV4, EntityType.IPV6, EntityType.DOMAIN, EntityType.URL,
    EntityType.EMAIL, EntityType.MD5, EntityType.SHA1, EntityType.SHA256, EntityType.SHA512,
    EntityType.MAC_ADDR, EntityType.ASN, EntityType.FILE,
    EntityType.REGISTRY_KEY, EntityType.MUTEX, EntityType.NETWORK_TRAFFIC,
    EntityType.USER_ACCOUNT, EntityType.COMMAND_LINE,
})

# A hash names content: it is never a reference or a victim by section alone.
_HASH_TYPES: frozenset[EntityType] = frozenset({
    EntityType.MD5, EntityType.SHA1, EntityType.SHA256, EntityType.SHA512})
# A reference section cites links and named publications, not hashes or files.
_REFERENCE_SECTION_TYPES: frozenset[EntityType] = frozenset({
    EntityType.URL, EntityType.DOMAIN, EntityType.EMAIL})
# A victim section names the target's own network/identity values — and a file
# only when it is a path (a bare "starter.ps1" dropped by the malware is not a
# victim mention, whatever the section).
_VICTIM_SECTION_TYPES: frozenset[EntityType] = frozenset({
    EntityType.IPV4, EntityType.IPV6, EntityType.DOMAIN, EntityType.EMAIL,
    EntityType.URL, EntityType.USER_ACCOUNT})


def enabled() -> bool:
    """True when IOC_ROLE_FILTER is on, which is the default."""
    return env_bool("IOC_ROLE_FILTER", default=True)


@dataclass(frozen=True)
class RoleDecision:
    """What the report's own words say an observable is, and why.

    `reason` is the rule that fired (a phrase, or `section:<name>`), for the
    ledger's `role_reason`; the caller prefixes the role itself (`role:victim`).
    """
    role: str
    reason: str
    matched: str          # the pattern that fired, for debugging
    sentence: str = ""    # the citing window, as located
    section: str = ""     # the section title above the mention


# ── Phrase rules ─────────────────────────────────────────────────────────────
# Evaluated on the lower-cased window around the mention.  `before` rules fire
# only when the keyword stands before the value AND the value's position is
# known ("the victim's server X", "APT29 targeted X"): a keyword after the
# value often governs another noun ("X redirected victims to …" is an attacker
# action), and without a position nothing can be said.  A negated keyword
# ("was NOT sinkholed") never fires.  When several rules match in one window,
# a `malicious` keyword wins over the softer roles.
#
# Every keyword is wrapped in word guards that treat "-" and "_" as word
# characters and a "." followed by a letter/digit as a domain dot, so "c2"
# inside the domain "c2.evil.example" or "payload" inside "payload.bin" is the
# VALUE, not a keyword — while a sentence-final "seized." still matches.

def _kw(*alts: str) -> re.Pattern[str]:
    return re.compile(r"(?<![A-Za-z0-9]\.)(?<![\w\-])(?:" + "|".join(alts)
                      + r")(?![\w\-]|\.[A-Za-z0-9])")


_PHRASE_RULES: tuple[tuple[str, re.Pattern[str], str, bool], ...] = (
    # neutralized: taken over by a researcher or a registrar, seized, null-routed.
    (NEUTRALIZED, _kw(r"sink[" + _WS + r"]?holed?", r"sinkhole"), "sinkholed", False),
    (NEUTRALIZED, _kw(r"seized", r"seizure"), "seized", False),
    (NEUTRALIZED, _kw(r"taken down", r"takedown"), "taken_down", False),
    (NEUTRALIZED, _kw(r"null[-" + _WS + r"]?routed"), "null_routed", False),
    (NEUTRALIZED, _kw(r"suspended by"), "suspended", False),
    # victim: the report names the target's own value — the keyword before it.
    (VICTIM, _kw(r"victims?"), "victim_named", True),
    (VICTIM, _kw(r"compromised (?:host|server|machine|endpoint|workstation|network|account"
                 r"|user|organisation|organization|company|system)"), "compromised", True),
    (VICTIM, _kw(r"target(?:s|ed|ing)?"), "targeted", True),
    (VICTIM, _kw(r"the target of"), "target_of", True),
    # reference: the sentence points at another publication, not at the value.
    (REFERENCE, _kw(r"for (?:more|further) (?:information|details|reading)"), "further_reading", False),
    (REFERENCE, _kw(r"as (?:described|reported|documented|analysed|analyzed) (?:by|in)"), "as_reported", True),
    (REFERENCE, _kw(r"according to"), "according_to", True),
    (REFERENCE, re.compile(r"(?<![A-Za-z0-9]\.)(?<![\w\-])see\b[^.!?]{0,25}?\b"
                           r"(blog|report|article|post|reference|appendix|section|link)"
                           r"(?![\w\-]|\.[A-Za-z0-9])"), "see_reference", True),
    (REFERENCE, _kw(r"refer to"), "refer_to", True),
    # legitimate abused: a public service the malware diverts or checks through.
    (LEGITIMATE_ABUSED, _kw(r"checks? (?:its )?connectivity", r"connectivity (?:check|test)"),
     "connectivity_check", False),
    (LEGITIMATE_ABUSED, _kw(r"legitimate (?:service|infrastructure|domain|platform|api)"),
     "legitimate_service", True),
    (LEGITIMATE_ABUSED, _kw(r"abused by"), "abused_by", False),
    (LEGITIMATE_ABUSED, _kw(r"(?:retrieved|resolved|queried|fetched) (?:the )?(?:public )?"
                             r"(?:ip|host|address) (?:via|with|through|using)",
                             r"(?:retrieved|resolved|queried) via"), "service_queried", False),
    # malicious, spelled out: the default when nothing fires is the same role.
    # "beaconed"/"lured to"/"redirected to"/a bare "phishing" name the attacker's
    # action on the value (#1196): they must beat a distant "targeted".
    (MALICIOUS, _kw(r"c2", r"command[- ]and[- ]control", r"beacon(?:s|ed|ing)?", r"exfiltrat\w*",
                    r"payload", r"phishing", r"malicious", r"dropper",
                    r"lured to", r"redirected to"),
     "malicious_named", False),
)

# The words that may stand between a "target*" keyword and the value when the
# keyword governs the value ("APT29 targeted the contoso.example domain"):
# articles, prepositions, auxiliaries, conjunctions, pronouns.  Any OTHER word in
# between is a noun the verb governs instead — "Targeted organisations were
# lured to X": "targeted" says what happened to the organisations, not what X
# is (#1196).  Numbers count as function words ("targeted in 2024 X").
_TARGET_GAP_FUNCTION_WORDS = frozenset("""
a about above after again against all also although always am among an and any are
as at be been being below between both but by can could did do does doing done
down during each etc few for from further had has have having he her here hers
him his how i if in into is it its itself just like may me might more most must
my no nor not now of off on once only or other our ours out over own same she
should so some such than that the their theirs them then there these they this
those through to too under until up very was we were what when where which while
who whom whose why will with would you your yours
""".split())


def _governs_other_noun(gap: str) -> bool:
    """True when the words between a `target*` keyword and the value contain a
    word that is not a function word: the keyword then governs that other noun
    of the sentence, not the value."""
    for tok in re.findall(r"[a-z0-9']+", gap):
        if tok in _TARGET_GAP_FUNCTION_WORDS or tok.isdigit():
            continue
        return True
    return False

# How far from the mention a phrase keyword may stand: 60 characters before
# the value, 80 after its end (a long URL is followed by "for more …").
_BEFORE_CHARS = 60
_AFTER_CHARS = 80

# A negated keyword: not / never / no longer / …n't, within 15 characters before
# the keyword and without crossing a sentence boundary.
_NEGATED = re.compile(r"(?:\bnot\b|\bnever\b|\bno longer\b|\w+n't\b)[^.!?]{0,15}$", re.IGNORECASE)

# ── Section rules ────────────────────────────────────────────────────────────
# Fired only when no phrase rule matched, on the lower-cased section title.
# The IoC pattern is checked first: a combined heading ("References and IOCs")
# is an IoC section.  References/Victim never apply to a hash, and References
# only to a link-like value (URL, domain, email).

_SECTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (MALICIOUS, re.compile(r"indicators? of compromise|\biocs?\b"), "ioc_section"),
    (VICTIM, re.compile(r"\bvictim|\bimpact\b|\baffected\b"), "victim_section"),
    (REFERENCE, re.compile(r"\breferences?\b|\backnowledg|\bfurther reading\b|\bexternal links?\b"
                           r"|\bbibliograph"), "references"),
)
_SECTION_ANY = re.compile("|".join(p.pattern for _, p, _ in _SECTION_RULES), re.IGNORECASE)

# ── Section headings ─────────────────────────────────────────────────────────
# A heading is a Markdown `#` line, a numbered one ("2.1 Indicators of
# Compromise"), a short "Title:" line, or an ALLCAPS line (what PDF extraction
# leaves of a styled heading).  Each carries a level (Markdown depth, number
# depth, 2 for the heuristic ones) so an unrecognized sub-heading can inherit
# its nearest recognized ancestor — but a same-level section never does.

_HEADING_MD = re.compile(r"^(#{1,6})[" + _WS + r"]+([^" + _WS + r"].*)$")
# A numbered heading is a short line whose number is followed by a title that
# starts like one (a capital or a digit): a footnote ("19 https://…") is long
# and its "title" a URL, body prose ("1.5 million hits") is not one either.
_HEADING_NUM = re.compile(r"^(\d{1,2}(?:\.\d{1,2}){0,3})[" + _WS + r"]*[\.\)]?[" + _WS + r"]+([^" + _WS + r"].*)$")
_HEADING_COLON = re.compile(r"^([^.!?\n]{3,60}):[" + _WS + r"]*$")


def heading_title(line: str) -> str | None:
    """The section title a line carries, or None when it is body text."""
    line = line.strip()
    if not line or len(line) > 120:
        return None
    m = _HEADING_MD.match(line)
    if m:
        return m.group(2).strip()
    # Heuristics for PDF-extracted headings (no Markdown): the title must be
    # short and start with a capital or a digit, so a prose line that ends in
    # ":" ("privileges on the victim's machine, including:") or a long example
    # caption ("Example of command used to download and execute X:") stay
    # body text.
    if len(line) > 80:
        return None
    m = _HEADING_NUM.match(line)
    # A numbered list item ("4. Victim's phone number associated with each
    # slotted SIM card") is not a section heading: headings are short titles.
    if m and len(m.group(2).split()) <= 6 and (m.group(2)[0].isupper() or m.group(2)[0].isdigit()):
        return m.group(2).strip()
    m = _HEADING_COLON.match(line)
    if m and len(m.group(1).split()) <= 5 and (m.group(1)[0].isupper() or m.group(1)[0].isdigit()):
        return m.group(1).strip()
    letters = [c for c in line if c.isalpha()]
    if (3 <= len(line) <= 60 and len(line.split()) <= 5 and letters
            and sum(c.isupper() for c in letters) / len(letters) > 0.85
            and not line.endswith((".", "!", "?", ",", ";"))):
        return line
    return None


def heading_level(line: str) -> int:
    """The level of a heading line: Markdown depth, number depth, 2 for the
    heuristic (colon / ALLCAPS) ones."""
    m = _HEADING_MD.match(line.strip())
    if m:
        return len(m.group(1))
    m = _HEADING_NUM.match(line.strip())
    if m:
        return m.group(1).count(".") + 1
    return 2


# Characters a defanged value is written with: "evil[.]com", "hxxp://…".  Both
# sides of the comparison drop them, so the refanged value still matches.
_DROP_CHARS = frozenset("[](){}")
# A match is a whole mention only when its neighbours are not word-ish: the
# value "evil.com" inside "notevil.com" or "evil.com.evil.org" is not a mention.
# A "." is word-ish only when it links two alphanumerics: the sentence dot of
# "Customer A (193.17.47.10)." still bounds the IP once the brackets are gone.
_WORDISH = frozenset(string.ascii_letters + string.digits + "-_'\\:/")
_ALNUM = frozenset(string.ascii_letters + string.digits)


def _norm_with_map(text: str) -> tuple[str, list[int]]:
    """Lower-cased `text` with the defang brackets dropped and every URL scheme
    (`http(s)`, `hxxp(s)`) read as `http`, plus the map from each kept character
    to its offset in `text`."""
    chars: list[str] = []
    imap: list[int] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in _DROP_CHARS:
            i += 1
            continue
        low8 = text[i:i + 8].lower()
        if low8 == "https://":
            chars.append("http://")
            imap.extend([i] * 7)        # one entry per character emitted: "http://" is 7
            i += 8
            continue
        low7 = text[i:i + 7].lower()
        if low7 == "http://":
            chars.append("http://")
            imap.extend([i] * 7)
            i += 7
            continue
        low5 = text[i:i + 5].lower()
        if low5 == "hxxps":
            chars.append("http")
            imap.extend([i] * 4)        # "http" is 4
            i += 5
            continue
        if low5[:4] == "hxxp":
            chars.append("http")
            imap.extend([i] * 4)
            i += 4
            continue
        # One source character may lower-case to several: emit each against
        # the same original offset, so the map never shifts.
        for ch in c.lower():
            chars.append(ch)
            imap.append(i)
        i += 1
    return "".join(chars), imap


def _bounded(norm: str, pos: int, vlen: int) -> bool:
    """The match at [pos, pos+vlen) of the normalised text is a whole mention:
    its neighbours are not word-ish characters (a "." counts only between two
    alphanumerics)."""
    if pos > 0:
        b = norm[pos - 1]
        if b in _WORDISH or (b == "." and pos > 1 and norm[pos - 2] in _ALNUM):
            return False
    end = pos + vlen
    if end < len(norm):
        a = norm[end]
        if a in _WORDISH or (a == "." and end + 1 < len(norm) and norm[end + 1] in _ALNUM):
            return False
    return True


# At most this many mentions of one value are evaluated: enough for a value
# cited in a summary, an IoC table and a references list, bounded in memory.
_MAX_MENTIONS = 50
# Above this pattern size the one-pass index falls back to per-value scans.
_MAX_INDEX_PATTERN = 400_000

# ── Figures (#958 item 4) ────────────────────────────────────────────────────
# Stage 1f appends each figure it read as a block delimited by the sentinels of
# `pipeline/stage1f_figures.py` (OPEN/CLOSE, "⟦figure N · kind⟧ … ⟦/figure N⟧").
# An observable whose mentions all fall inside such a block was transcribed
# by the vision model, not read in the report's own text: it gets a distinct
# confidence (below the auto-accept level, so the review page shows it instead
# of accepting it silently) and a visible source (`figure:N`).
FIGURE_OBSERVABLE_CONFIDENCE = 0.85


def figure_blocks(
    text: str,
    *,
    known_ordinals: Collection[int] | None = None,
) -> list[tuple[int, int, int, str]]:
    """The figure blocks of `text` as (start, end, ordinal, kind) spans.

    Parsed from the sentinel blocks Stage 1f injects (`stage1f_figures.OPEN` /
    `CLOSE`); the import is lazy because stage1f pulls pdfplumber and this
    module is imported by Stage 2.  Both sentinels must stand on their own
    line, as Stage 1f always writes them — a pair forged inside a prose line
    of the report's own text is not a block.  Opens and closes are paired IN
    TEXT ORDER: a close pairs only with an open that STARTS BEFORE it, so a
    close sentinel forged in the report's own text (which precedes every
    appended block) cannot swallow a real block into an inverted span and
    erase it.  An unmatched open sentinel is ignored rather than extended to
    the end of the text, because `stage1f_figures.render_block()` always emits
    a closing sentinel (even for `EMPTY_KINDS`); a close without a preceding
    open is ignored as well.  When `known_ordinals` is given, open and close
    events whose ordinal is not in it are ignored.
    """
    from pipeline.stage1f_figures import CLOSE, OPEN  # lazy: pdfplumber is heavy
    out: list[tuple[int, int, int, str]] = []
    # Stage 1f always writes a block on its own lines (inject/inject_append
    # separate it with a newline), so both sentinels are anchored to a whole
    # line: a pair forged mid-line in the report's own text is prose, not a
    # figure block, and must not mark the values around it as vision-read.
    open_re = re.compile(r"^" + re.escape(OPEN) + r"figure\s+(\d+)\s*·\s*([^" + re.escape(CLOSE)
                         + r"]*)" + re.escape(CLOSE) + r"[ \t]*$", re.MULTILINE)
    close_re = re.compile(r"^" + re.escape(OPEN) + r"/figure\s+(\d+)\s*" + re.escape(CLOSE)
                          + r"[ \t]*$", re.MULTILINE)
    events = [(m.start(), True, m) for m in open_re.finditer(text)]
    events += [(m.start(), False, m) for m in close_re.finditer(text)]
    events.sort(key=lambda ev: ev[0])
    open_at: dict[int, tuple[int, str]] = {}
    for _pos, is_open, m in events:
        ordinal = int(m.group(1))
        if known_ordinals is not None and ordinal not in known_ordinals:
            continue
        if is_open:
            open_at[ordinal] = (m.start(), m.group(2).strip())
        elif ordinal in open_at:                    # close after its open, by construction
            start, kind = open_at.pop(ordinal)
            out.append((start, m.end(), ordinal, kind))
    out.sort()
    return out


class ReportContext:
    """One report's text, indexed once for the role rules.

    Sentence bounds and heading lines are computed lazily, once per report.
    Mentions are searched in the NORMALISED text (`_norm_with_map`: lower-cased,
    defang brackets dropped, `hxxp` read as `http`), so one scan finds the exact
    AND the defanged mentions of a value; `index_values` builds the
    value → mentions index in ONE pass over that text, and locating every
    observable afterwards is a dict lookup.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self._norm, self._imap = _norm_with_map(text)
        self._bounds: list[tuple[int, int]] | None = None
        self._headings: list[tuple[int, str, int]] | None = None
        self._index: dict[str, list[int]] | None = None
        self._figs: list[tuple[int, int, int, str]] | None = None

    # ── locating mentions ────────────────────────────────────────────────────
    def index_values(self, values) -> None:
        """Index every value of `values` in one pass over the normalised text:
        folded value → its mention offsets (word-bounded, first
        `_MAX_MENTIONS`).  Defanged mentions are found too, because the scan
        runs on the normalised text.  Folded is lower-cased, but for the path
        of a URL: /A and /a are two entries (#1421)."""
        normed: dict[str, dict[str, str]] = {}   # normalised value -> {folded value: its cased tail}
        for v in values:
            if v:
                normed.setdefault(_norm_with_map(v)[0], {})[fold(v)] = cased_tail(v)
        uniq = sorted(normed, key=len, reverse=True)
        self._index = {}
        if not uniq:
            return
        if len(uniq) > 32 and sum(len(v) for v in uniq) <= _MAX_INDEX_PATTERN:
            pattern = _compile_pattern("|".join(re.escape(v) for v in uniq))
            for m in pattern.finditer(self._norm):
                if not _bounded(self._norm, m.start(), len(m.group())):
                    continue
                pos = self._imap[m.start()] if m.start() < len(self._imap) else m.start()
                for v, tail in normed.get(m.group(), {m.group(): ""}).items():
                    lst = self._index.get(v)
                    if lst is not None and len(lst) >= _MAX_MENTIONS:
                        continue
                    if tail and not writes_tail(self._written(m.start(), len(m.group())), tail):
                        continue
                    if lst is None:
                        self._index[v] = [pos]
                    else:
                        lst.append(pos)
            for folded in normed.values():    # values the alternation missed
                for v in folded:
                    if v not in self._index:
                        self._scan_value(v)
        else:
            for folded in normed.values():
                for v in folded:
                    self._scan_value(v)

    def _written(self, start: int, length: int) -> str:
        """The report's own text behind `length` normalised characters from `start`."""
        return self.text[self._imap[start]:self._imap[start + length - 1] + 1]

    def _scan_value(self, v: str) -> list[int]:
        """All word-bounded occurrences of `v` in the normalised text (exact
        and defanged), capped; stored in the index when there is one."""
        nv = _norm_with_map(v)[0]
        tail = cased_tail(v)
        out: list[int] = []
        pos = self._norm.find(nv)
        while pos >= 0 and len(out) < _MAX_MENTIONS:
            if (_bounded(self._norm, pos, len(nv)) and pos < len(self._imap)
                    and (not tail or writes_tail(self._written(pos, len(nv)), tail))):
                out.append(self._imap[pos])
            pos = self._norm.find(nv, pos + 1)
        if out and self._index is not None:
            self._index[v] = out
        return out

    def mention_positions(self, value: str) -> list[int]:
        """Every offset in the report where `value` is mentioned as a whole
        word — exact or defanged (case and defang insensitive, but for the
        case of a URL's path, #1421) — or []."""
        if not value:
            return []
        key = fold(value)
        if self._index is not None:
            if key not in self._index:
                self._scan_value(key)
            return self._index.get(key, [])
        return self._scan_value(key)

    def locate(self, value: str) -> int | None:
        """The first offset where `value` is mentioned, or None."""
        positions = self.mention_positions(value)
        return positions[0] if positions else None

    # ── sentences, lines, sections ──────────────────────────────────────────
    def _sentence_bounds(self) -> list[tuple[int, int]]:
        if self._bounds is None:
            self._bounds = evidence_span.sentence_bounds(self.text)
        return self._bounds

    def mention_span(self, pos: int, cap: int = 300) -> tuple[int, int]:
        """The (start, end) in the report of the window around the mention at
        `pos`: the sentence holding it, cut to `cap` characters on each side
        AND to the mention's own line — a bullet list or a table row does not
        lend its neighbour's words to the mention."""
        bounds = self._sentence_bounds()
        if not bounds:
            return (0, 0)
        idx = bisect_right([b[0] for b in bounds], pos) - 1
        if idx < 0:
            idx = 0
        start, end = bounds[idx]
        line_lo = self.text.rfind("\n", 0, pos) + 1
        line_hi = self.text.find("\n", pos)
        if line_hi == -1:
            line_hi = len(self.text)
        return (max(start, pos - cap, line_lo), min(end, pos + cap, line_hi))

    def mention_window(self, pos: int, cap: int = 300) -> str:
        """`mention_span` as text."""
        lo, hi = self.mention_span(pos, cap)
        return self.text[lo:hi]

    def sentence_at(self, pos: int) -> str:
        """The sentence (or table row) of the report that holds offset `pos`:
        the last one that starts at or before it."""
        bounds = self._sentence_bounds()
        if not bounds:
            return ""
        idx = bisect_right([b[0] for b in bounds], pos) - 1
        if idx < 0:
            idx = 0
        start, end = bounds[idx]
        return self.text[start:end]

    def _heading_list(self) -> list[tuple[int, str, int]]:
        if self._headings is None:
            headings: list[tuple[int, str, int]] = []
            pos = 0
            for line in self.text.splitlines(keepends=True):
                title = heading_title(line)
                if title is not None:
                    headings.append((pos, title, heading_level(line)))
                pos += len(line)
            self._headings = headings
        return self._headings

    def section_at(self, pos: int) -> str:
        """The title of the section `pos` falls in: the nearest heading above
        it — or, when that heading is an unrecognized sub-heading, its nearest
        recognized ancestor (an IOC parent beats a generic sub-heading)."""
        headings = self._heading_list()
        if not headings:
            return ""
        idx = bisect_right([h[0] for h in headings], pos) - 1
        if idx < 0:
            return ""
        h_pos, h_title, h_level = headings[idx]
        if _SECTION_ANY.search(h_title.lower()):
            return h_title
        for j in range(idx - 1, -1, -1):
            _p_pos, p_title, p_level = headings[j]
            if p_level < h_level and _SECTION_ANY.search(p_title.lower()):
                return p_title
        return h_title

    def _figure_list(self) -> list[tuple[int, int, int, str]]:
        if self._figs is None:
            self._figs = figure_blocks(self.text)
        return self._figs

    def figure_at(self, pos: int) -> tuple[int, str] | None:
        """The (ordinal, kind) of the figure block holding offset `pos`, or
        None when `pos` is in the report's own text."""
        for start, end, ordinal, kind in self._figure_list():
            if start <= pos < end:
                return ordinal, kind
        return None

    def figure_ordinals(self, positions) -> list[int]:
        """The ordinals of the figure blocks each offset of `positions` falls
        in (one ordinal per matching offset, duplicates kept)."""
        out: list[int] = []
        for p in positions:
            fig = self.figure_at(p)
            if fig is not None:
                out.append(fig[0])
        return out

    def context_for(self, entity: RawEntity) -> tuple[str, str, int | None]:
        """The (window around the first mention, section title, offset of the
        mention in the window) the report cites `entity` in.  Without any
        anchor the entity's own `context` is the sentence, no section is known
        and the mention's offset is unknown."""
        positions = self.mention_positions(entity.value)
        quote = (entity.evidence_text or "").strip()
        if quote and not positions:
            try:
                span = evidence_span.locate(quote, self.text)
            except Exception:  # noqa: BLE001 — a quote that cannot be located is no span: the value's own mentions still decide
                span = None
            if span is not None:
                positions = [span.start]
        if not positions and entity.evidence_start is not None and 0 <= entity.evidence_start < len(self.text):
            positions = [entity.evidence_start]
        if positions:
            pos = positions[0]
            lo, _hi = self.mention_span(pos)
            return self.mention_window(pos), self.section_at(pos), max(0, pos - lo)
        return (entity.context or quote or ""), "", None


def _negated(low_text: str, abs_start: int) -> bool:
    """A negation (not / never / no longer / …n't) stands within 15 characters
    before the keyword at `abs_start`, without crossing a sentence boundary."""
    prefix = low_text[max(0, abs_start - 30):abs_start]
    return bool(_NEGATED.search(prefix))


def role_from_context(sentence: str, section: str, value: str = "",
                      value_pos: int | None = None,
                      entity_type: EntityType | None = None) -> RoleDecision | None:
    """The role the citing `sentence` and `section` title give an observable.

    Phrase rules first, on the window around the value when `value_pos` is
    known (a keyword far from the mention governs another word); a negated
    keyword never fires; a `malicious` keyword in the window beats the softer
    roles; section rules when no phrase matched; a `target*` keyword that
    governs another noun of the sentence does not make the value a victim —
    when no section rule speaks either, it returns `undetermined` (review)
    instead (#1196).  None when nothing fires,
    which leaves the role at its default `malicious`.
    """
    low_s = sentence.lower()
    phrase_text = low_s
    shift = 0
    if value and value_pos is not None:
        lo = max(0, value_pos - _BEFORE_CHARS)
        hi = min(len(low_s), value_pos + len(value) + _AFTER_CHARS)
        # Do not cut a word in half: the patterns' \\b must see the same words
        # the report has.
        while lo > 0 and not low_s[lo].isspace():
            lo -= 1
        while hi < len(low_s) and not low_s[hi].isspace():
            hi += 1
        phrase_text = low_s[lo:hi]
        shift = lo
    matched: list[tuple[int, str, str, str]] = []
    target_misfire: tuple[str, str] | None = None
    for i, (role, pattern, reason, before_only) in enumerate(_PHRASE_RULES):
        for m in pattern.finditer(phrase_text):
            if _negated(low_s, m.start() + shift):
                continue
            if before_only and (value_pos is None or (m.end() + shift) > value_pos):
                continue    # keyword after the value, or no position: not this role
            if (role == VICTIM and reason == "targeted" and value and value_pos is not None
                    and _governs_other_noun(low_s[m.end() + shift:value_pos])):
                # "targeted" governs another noun of the sentence ("Targeted
                # organisations were lured to X"): the value is not the target
                # — sent to review (undetermined), never classed victim (#1196).
                target_misfire = (reason + "_other_noun", pattern.pattern)
                continue
            matched.append((i, role, reason, pattern.pattern))
            break
    for _i, role, reason, pat in matched:
        if role == MALICIOUS:
            return RoleDecision(role, reason, pat, sentence=sentence, section=section)
    if matched:
        _i, role, reason, pat = matched[0]
        return RoleDecision(role, reason, pat, sentence=sentence, section=section)
    low_sec = section.lower()
    for role, pattern, reason in _SECTION_RULES:
        if not pattern.search(low_sec):
            continue
        if role == REFERENCE and entity_type is not None and entity_type not in _REFERENCE_SECTION_TYPES:
            continue
        if role == VICTIM and entity_type is not None:
            if entity_type in _HASH_TYPES:
                continue
            if entity_type not in _VICTIM_SECTION_TYPES and not (
                    entity_type == EntityType.FILE and value and ("\\" in value or "/" in value)):
                continue
        return RoleDecision(role, f"section:{reason}", pattern.pattern,
                            sentence=sentence, section=section)
    if target_misfire is not None:
        # No other rule spoke: the misfired "target*" sends the value to
        # review (undetermined) instead of classing it victim (#1196).
        return RoleDecision(UNDETERMINED, target_misfire[0], target_misfire[1],
                            sentence=sentence, section=section)
    return None


def role_for_entity(entity: RawEntity, ctx: ReportContext) -> RoleDecision | None:
    """The role of one extracted observable, from the report's own words.

    EVERY mention of the value is evaluated and the most malicious role wins.
    None when the filter is off or no rule fires — the caller then keeps the
    default: an Indicator.
    """
    if not enabled():
        return None
    decisions: list[RoleDecision] = []
    from pipeline.host_artifacts import has_literal_value

    if entity.mentions and has_literal_value(entity):
        positions = [m.start for m in entity.mentions if m.mapped and m.start is not None
                     and 0 <= m.start < len(ctx.text)]
    else:
        positions = ctx.mention_positions(entity.value)
    quote = (entity.evidence_text or "").strip()
    if quote:
        try:
            span = evidence_span.locate(quote, ctx.text)
        except Exception:  # noqa: BLE001 — a quote that cannot be located is no span: the value's own mentions still decide
            span = None
        if span is not None and span.start not in positions:
            positions = [span.start, *positions]
    if not positions and entity.evidence_start is not None and 0 <= entity.evidence_start < len(ctx.text):
        positions = [entity.evidence_start]
    for pos in positions:
        lo, _hi = ctx.mention_span(pos)
        window = ctx.mention_window(pos)
        decision = role_from_context(window, ctx.section_at(pos), value=entity.value,
                                     value_pos=max(0, pos - lo), entity_type=entity.entity_type)
        if decision is not None:
            decisions.append(decision)
    if not decisions and not positions:
        # No mention located in the report: only the entity's own context
        # (Stage 2's citing sentence) can speak, and without a position the
        # before-only rules stay silent.
        fallback = entity.context or quote
        if fallback:
            decision = role_from_context(fallback, "", value=entity.value, value_pos=None,
                                         entity_type=entity.entity_type)
            if decision is not None:
                decisions.append(decision)
    if not decisions:
        return None
    # The most malicious role wins: malicious=6 is the highest rank.
    return max(decisions, key=lambda d: _ROLE_RANK.get(d.role, 0))
