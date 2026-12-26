"""The gazetteer's ordinary-word policy, step 2: the naming constructions that
identify an occurrence (docs/gazetteer-ordinary-words.md, "Operational
contract for context checks").

A CONTEXT form ("page", "route", "joker") is a name only when the sentence
names the object, and a form that names two ATT&CK objects ("snake",
"carbanak") only when the sentence says which.  `evidence` reads the
occurrence's unit and returns the ATT&CK IDs it names, and how:

- attached_id: "Machete (S0409)", "the Play threat actor (G1040)", a
  Markdown link label pointing to the object's ATT&CK page;
- alias: "Elise malware, also known as Page", "Turla, also called Snake",
  "Snake, the Uroburos malware" — the anchor is another name of the same
  object and must be identified itself (`anchor_ok`);
- typed: "Cuba ransomware", "the ping utility", "a ransomware called Cuba",
  "Joker, the Android billing-fraud malware" — with the nouns the form's rule
  lists, and the platform word it requires.  A form whose rule lists none
  ("play", "snake", "page") is never resolved by a type: "Play ransomware"
  does not say actor or software;
- command / executable: "ping -n 1 localhost", "The command route print",
  "expand.exe" — the command forms only.

Before them: an occurrence inside a URL, a file name or a dotted identifier
("landing_page.png", "KR.joker") is not a name (`embedded`), except an
executable for a command form; one inside a conflicting sense the rule names
("Google Play", "Joker's Stash") is `conflicting_sense`.

The unit is the sentence.  A Markdown list item, table row, heading or
indented code line is its own unit; a display-wrapped paragraph is read whole
before it is cut into sentences.  Nothing outside the unit counts: no
coreference across sentences.  Per-form rules:
pipeline/data/gazetteer_context_rules.json.
"""
from __future__ import annotations

import bisect
import functools
import hashlib
import itertools
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from api.logging_config import get_logger
from pipeline.regex_safety import compile_pattern

logger = get_logger(__name__)

_PATH = Path(__file__).parent / "data" / "gazetteer_context_rules.json"

# (anchor name key, anchor start, anchor end, ATT&CK ID) -> is the anchor identified as that object
AnchorCheck = Callable[[str, int, int, str], bool]


@dataclass(frozen=True)
class Evidence:
    ids: frozenset[str] = frozenset()   # the ATT&CK IDs the unit names this occurrence as
    rule: str | None = None             # the construction that named the first one
    excluded: str | None = None         # embedded | conflicting_sense


@functools.lru_cache(maxsize=1)
def _load() -> tuple[dict, str | None]:
    try:
        raw = _PATH.read_bytes()
        return json.loads(raw), hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()[:12]
    except (OSError, ValueError) as exc:
        logger.warning(f"[gazetteer policy] {_PATH.name} unreadable, no construction qualifies a form: "
                       f"{type(exc).__name__}: {exc}")
        return {"forms": {}}, None


def rules_version() -> str | None:
    """Short hash of the constructions file, or None when the file cannot be read."""
    return _load()[1]


def form_rule(name_key: str) -> dict:
    """The construction rule of one ambiguous form, or an empty dict when the file has none."""
    return _load()[0].get("forms", {}).get(name_key, {})


# ── The unit ──────────────────────────────────────────────────────────────────

_STRUCTURAL = re.compile(r"^(?:\s*(?:[-*+]\s|\d+[.)]\s|\||#|>|```|~~~)|\t| {4})")
_SENTENCE_END = re.compile(r"[.!?][\"”’')\]]*\s+(?=[\"“'(\[]?[A-Z0-9])")


def _line(text: str, start: int, end: int) -> tuple[int, int]:
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    return ls, len(text) if le < 0 else le


@functools.lru_cache(maxsize=8)
def _plain_runs(text: str) -> tuple[list[int], list[int], list[int]]:
    """The lines of `text`: where each starts, and for each the start and the end of the
    display-wrapped paragraph (plain, non-blank lines in a row) it belongs to.  A line that is
    in none gives the line after it for a start and the line before it for an end: it extends
    neither.  The text is read once, not once per occurrence (#1637)."""
    begins = [0, *(m.end() for m in re.finditer("\n", text))]
    ends = [*(i - 1 for i in begins[1:]), len(text)]
    plain = [bool(line.strip()) and not _STRUCTURAL.match(line)
             for line in (text[b:e] for b, e in zip(begins, ends, strict=True))]
    first, last = [e + 1 for e in ends], [b - 1 for b in begins]
    for i in range(len(begins)):
        if plain[i]:
            first[i] = first[i - 1] if i and plain[i - 1] else begins[i]
    for i in reversed(range(len(begins))):
        if plain[i]:
            last[i] = last[i + 1] if i + 1 < len(begins) and plain[i + 1] else ends[i]
    return begins, first, last


@functools.lru_cache(maxsize=64)
def _sentence_ends(text: str, start: int, end: int) -> tuple[list[int], list[int]]:
    """Where the sentence ends of text[start:end] begin and end."""
    spans = [m.span() for m in _SENTENCE_END.finditer(text, start, end)]
    return [s for s, _ in spans], [e for _, e in spans]


def unit(text: str, start: int, end: int) -> tuple[int, int]:
    """Offsets of the sentence around text[start:end]."""
    ls, le = _line(text, start, end)
    if not _STRUCTURAL.match(text[ls:le]):      # a display-wrapped paragraph: the plain lines around it
        begins, first, last = _plain_runs(text)
        i, j = bisect.bisect_right(begins, ls) - 2, bisect.bisect_right(begins, le)
        if i >= 0:
            ls = first[i]
        if j < len(begins):
            le = last[j]
    begin_at, end_at = _sentence_ends(text, ls, le)
    before, after = bisect.bisect_right(end_at, start), bisect.bisect_left(begin_at, end)
    return (end_at[before - 1] if before else ls), (begin_at[after] + 1 if after < len(begin_at) else le)


# ── Not a name, or another sense ──────────────────────────────────────────────

def _char(text: str, i: int) -> str:
    return text[i] if 0 <= i < len(text) else ""


def _is_executable(text: str, end: int) -> bool:
    return text[end:end + 4].lower() == ".exe" and not _char(text, end + 4).isalnum()


# What the reading of URLs stops at (issue #407).  A URL starts at its scheme ("://") or at
# "www."; it ends at a blank, a quote or a dash, or at a closing bracket it does not open:
# "(see https://x.com)" ends before the ")", "https://x.com/a(b)/c" does not.
_URL_MARK = re.compile(r"(?P<start>://|(?<![\w.])www\.)|(?P<open>[(\[<])|(?P<close>[)\]>])|(?P<end>[\s\"«»“”—–])",
                       re.I)


@functools.lru_cache(maxsize=8)
def _url_spans(text: str) -> tuple[list[int], list[int]]:
    """Where a name lies in a URL of `text`: the positions from which one does, in order, and
    for each the furthest end of the URLs read so far.  The whole text is read once, not once
    per name and per URL (#1642)."""
    spans: list[tuple[int, int]] = []
    unfinished: list[tuple[int, int]] = []     # (position after the start mark, brackets open there)
    depth = 0
    for mark in _URL_MARK.finditer(text):
        if mark["start"]:
            unfinished.append((mark.end(), depth))
        elif mark["open"]:
            depth += 1
        else:
            # A closing bracket ends the URLs begun at this depth, which are the last ones.
            while unfinished and (mark["end"] or unfinished[-1][1] == depth):
                spans.append((unfinished.pop()[0], mark.start()))
            if mark["close"]:
                depth -= 1
    spans += [(begin, len(text)) for begin, _ in unfinished]
    spans.sort()
    return [begin for begin, _ in spans], list(itertools.accumulate((end for _, end in spans), max))


def _in_url(text: str, start: int) -> bool:
    begins, ends = _url_spans(text)
    i = bisect.bisect_right(begins, start) - 1
    return i >= 0 and start < ends[i]


def embedded(text: str, start: int, end: int) -> bool:
    """Inside a URL, a path, a file name or a dotted identifier — a
    Markdown link's label is not."""
    before, after = _char(text, start - 1), _char(text, end)
    if before and before in "/\\_@" or after and after in "/\\_@":
        return True
    if before == "." and _char(text, start - 2).isalnum():
        return True
    if after == "." and _char(text, end + 1).isalnum():
        return True
    if before == "[" and text.startswith("](", end):
        return False
    return _in_url(text, start)


@functools.lru_cache(maxsize=256)
def _phrase(phrase: str) -> re.Pattern:
    body = re.sub(r"['’]", "['’]", re.escape(phrase))
    return re.compile(r"(?<![\w-])" + body + r"s?(?![\w-])", re.I)


def _conflicting(text: str, start: int, end: int, u0: int, u1: int, phrases) -> bool:
    return any(m.start() <= start and end <= m.end()
               for p in phrases for m in _phrase(p).finditer(text, u0, u1))


# ── Constructions ─────────────────────────────────────────────────────────────

_STOP = (r"(?:and|or|nor|of|in|on|to|with|for|the|a|an|by|from|is|was|are|were|as|at|that|which|this"
         r"|these|its|it|not|but|than|vs|versus)")
# Between "a" and the type noun of an apposition, a preposition makes the head
# another noun: "a report about malware" is a report, not a malware (issue #360).
# Only the words that change the head or open a clause block it, so "a family of malware"
# and "a variant of the malware" keep the malware head: of, and, or, the, a, an, its, as stay allowed.
_APPOS_BLOCK = (r"(?:about|regarding|against|into|onto|via|under|over|between|among|within|without|like|per"
                r"|concerning|on|in|to|for|from|by|with|at|than|vs|versus|that|which|is|was|are|were|not|but)")
# A display-wrapped sentence breaks its lines: "Machete\n(S0409)" is one sentence, so one
# line break counts as a blank between a name and what follows it (issue #408).  A blank
# line ("\n\n") ends the paragraph and is no gap.
_GAP = r"(?:[ \t]+|[ \t]*\r?\n[ \t]*)"     # at least one blank
_GAP_OPT = r"[ \t]*(?:\r?\n[ \t]*)?"       # none, or a blank
_ID_AFTER = re.compile(r"((?:[ \t]+[A-Za-z][\w-]*){0,3}?)" + _GAP_OPT
                       + r"[(\[][ \t]*(?:ID:?[ \t]*)?([GS]\d{4})[ \t]*[)\]]")
_ATTACK_LINK = re.compile(r"\]\((?:https?://)?attack\.mitre\.org/(?:software|groups)/([GS]\d{4})/?[)#]", re.I)


def _attached_id(text: str, start: int, end: int, u1: int) -> str | None:
    if _char(text, start - 1) == "[":
        m = _ATTACK_LINK.match(text, end)
        if m:
            return m.group(1).upper()
    m = _ID_AFTER.match(text, end)
    # The ID must lie in the unit too: "- Machete" then "(S0409)" on the next line is another one.
    if m and m.start(2) < u1 and not re.search(rf"\b{_STOP}\b", m.group(1), re.I):
        return m.group(2)
    return None


_P = r"[\s,;:(\[\"“”'’]"
_CUE = (r"(?:also\s+known\s+as|also\s+called|also\s+referred\s+to\s+as|also\s+tracked\s+as|known\s+as"
        r"|a\.k\.a\.?|aka|dubbed)")
# A negated gap is no alias, contracted (isn't, wasn’t) or not.
_NEG = r"(?:not|no|never|nor|unlike|unrelated|distinct|different)"
_ALIAS_GAP = re.compile(rf"{_P}*(?:(?!{_NEG}\b|[\w-]*n['’]t\b)[\w-]+{_P}+){{0,3}}?{_CUE}{_P}*(?:the\s+)?", re.I)
# Right after the name, an ATT&CK ID in brackets may come before the punctuation and the cue:
# "Turla (G0010), also called Snake" (issue #410).  Only where the name precedes the occurrence:
# an ID after the occurrence is its own attached ID.
_ALIAS_GAP_AFTER_NAME = re.compile(rf"(?:{_P}*[(\[][ \t]*(?:ID:?[ \t]*)?[GS]\d{{4}}[ \t]*[)\]])?"
                                   + _ALIAS_GAP.pattern, re.I)
_APPOSITIVE_GAP = re.compile(r",\s+the\s+", re.I)
_MAX_GAP = 80


@functools.lru_cache(maxsize=4096)
def _name_re(name_key: str) -> re.Pattern:
    return re.compile(r"(?<![^\W_])(?<!-)" + re.escape(name_key) + r"(?![^\W_])(?!-)", re.I)


def _alias(text: str, start: int, end: int, u0: int, u1: int, names, cid: str,
           anchor_ok: AnchorCheck) -> bool:
    """`names` (another name of `cid`) stands in an alias relation with the occurrence."""
    for name in names:
        for m in _name_re(name).finditer(text, u0, u1):
            a0, a1 = m.span()
            if a1 <= start:
                gap = text[a1:start]
                ok = len(gap) <= _MAX_GAP and _ALIAS_GAP_AFTER_NAME.fullmatch(gap)
            elif a0 >= end:
                gap = text[end:a0]
                ok = len(gap) <= _MAX_GAP and (_ALIAS_GAP.fullmatch(gap) or _APPOSITIVE_GAP.fullmatch(gap))
            else:
                continue
            if ok and anchor_ok(name, a0, a1, cid):
                return True
    return False


@functools.lru_cache(maxsize=256)
def _typed_res(nouns: tuple[str, ...]) -> tuple[re.Pattern, re.Pattern, re.Pattern]:
    alt = "|".join(re.escape(n).replace(r"\ ", r"\s+") for n in sorted(nouns, key=len, reverse=True))
    after = re.compile(rf"{_GAP}(?:(?!{_STOP}\b)[\w-]+{_GAP})?(?:{alt})(?![\w-])", re.I)
    appositive = re.compile(rf",{_GAP}(?:the|an?){_GAP}(?:(?!{_APPOS_BLOCK}\b)[\w-]+{_GAP}){{0,3}}?"
                            rf"(?:{alt})(?![\w-])", re.I)
    before = re.compile(rf"(?<![\w-])(?:{alt}){_GAP}(?:family{_GAP})?(?:called|named|dubbed|known{_GAP}as)"
                        rf"{_GAP}[\"“']?$", re.I)
    return after, appositive, before


def _typed(text: str, start: int, end: int, u0: int, u1: int, rule: dict) -> bool:
    nouns = tuple(rule.get("typed", ()))
    if not nouns:
        return False
    required = rule.get("requires")
    if required and not any(_name_re(w).search(text, u0, u1) for w in required):
        return False
    after, appositive, before = _typed_res(nouns)
    return bool(after.match(text, end, u1) or appositive.match(text, end, u1)
                or before.search(text[u0:start]))


_RUN_WORDS = frozenset({"run", "runs", "ran", "running", "execute", "executes", "executed", "executing",
                        "launch", "launches", "launched", "invoke", "invokes", "invoked", "issue", "issues",
                        "issued", "command", "commands", "use", "uses", "used", "using", "call", "calls",
                        "called", "via"})


_MAX_ARGS = 1000         # what is read of a line on each side of a command name


@functools.lru_cache(maxsize=64)
def _args_re(args: str) -> re.Pattern:
    # The one regex read from the rules file: compiled like every other pattern that
    # comes from data (ADR-0049, #1621). ASCII: re2's \b and \d are, so both engines agree.
    return compile_pattern(r"[ \t]+" + args, re.I | re.ASCII)


def _command(text: str, start: int, end: int, args: str) -> bool:
    """The form in a command position, followed by the arguments its rule lists."""
    ls, le = _line(text, start, end)
    # The rest of the line only: re2 converts the whole string it is given, at each call.
    if not _args_re(args).match(text[end:min(le, end + _MAX_ARGS)]):
        return False
    prefix = text[max(ls, start - _MAX_ARGS):start]
    if re.search(r"\becho\b", prefix[-40:], re.I):
        return False
    p = prefix.rstrip()
    if not p or p[-1] in "`>$#|&;:(" or re.search(r"(?:/c|/k|-c|-command)$", p, re.I):
        return True
    words = re.findall(r"[A-Za-z]+", p)
    return bool(words) and words[-1].lower() in _RUN_WORDS


def evidence(text: str, start: int, end: int, name_key: str, candidates: Mapping[str, str],
             names_by_id: Mapping[str, frozenset[str]], anchor_ok: AnchorCheck | None) -> Evidence:
    """What the unit around text[start:end] says the occurrence names, among
    `candidates` (ATT&CK ID -> entity type).  `anchor_ok` None: no alias
    construction (an anchor's own check, so as not to loop)."""
    rule = form_rule(name_key)
    single = frozenset(candidates) if len(candidates) == 1 else frozenset()
    if rule.get("command") and _is_executable(text, end):
        return Evidence(single, "executable" if single else None)
    if embedded(text, start, end):
        return Evidence(excluded="embedded")
    u0, u1 = unit(text, start, end)
    if _conflicting(text, start, end, u0, u1, rule.get("exclude", ())):
        return Evidence(excluded="conflicting_sense")

    found: dict[str, str] = {}
    attached = _attached_id(text, start, end, u1)
    if attached is not None and attached in candidates:
        found[attached] = "attached_id"
    if anchor_ok is not None:
        for cid in candidates:
            if cid not in found and _alias(text, start, end, u0, u1,
                                           sorted(names_by_id.get(cid, frozenset()) - {name_key}),
                                           cid, anchor_ok):
                found[cid] = "alias"
    if not found and single:
        if _typed(text, start, end, u0, u1, rule):
            found = dict.fromkeys(single, "typed")
        elif rule.get("command") and _command(text, start, end, rule["command"]):
            found = dict.fromkeys(single, "command")
    return Evidence(frozenset(found), next(iter(found.values()), None))
