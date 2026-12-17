"""Aliases of generated threat actors, malware and tools, from ATT&CK (#975, lot 1).

An object that Stage 4 builds from a row takes as aliases the other ATT&CK
spellings of its own identifier that the report writes as whole words, or that
one of its shipping rows carries. A spelling counts only when it names this
object and no other: it has one ATT&CK identifier across every type, it is not
the name of another object of the bundle (compared with Stage 4b's merge key, so
"Cozy-Bear" refuses "Cozy Bear"), and the report does not write it as part of
the name of another object.

The report cannot add an alias with a sentence of its own ("X (aka Y)"): that
pattern would let a hostile report merge two objects in OpenCTI (decision of
2026-12-16, #975). Every spelling considered goes to the MappingLedger with its
source and, when the report gives one, its sentence; a refusal gives its reason.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from unicodedata import category, normalize

from pipeline import gazetteer_policy
from pipeline.aliases import alias_surface_forms, attack_ids_for_surface, mitre_id_for
from pipeline.bundle_ledger import MappingLedger
from pipeline.evidence_span import sentence_bounds
from pipeline.stage3_llm import _GENERIC_ACTOR_TERMS, _GENERIC_MALWARE_TERMS
from pipeline.stage4b_graph_completion import (  # the key Stage 4b merges names on, and the reasons
    HELD_FOR_REVIEW,
    NOT_REVIEWED,
    REJECTED_BY_ANALYST,
    _norm_name,
)
from pipeline.stix_access import field

# The largest group of the shipped gazetteer has 16 spellings, its name included.
MAX_OBJECT_ALIASES = 16
# Characters kept on each side of a spelling in the ledger: the window the review
# uses for a mention (ioc_role.mention_span, cap=300).
SENTENCE_CAP = 300
_GENERIC = _GENERIC_ACTOR_TERMS | _GENERIC_MALWARE_TERMS | {
    "actor", "threat actor", "group", "the group", "tool", "the tool", "apt", "bear",
}
# An ATT&CK identifier written as a spelling: G0016, S0002, TA0001, T1059, T1059.001, DS0022.
_ATTACK_ID = re.compile(r"[a-z]{1,2}[0-9]{4}(?:\.[0-9]{3})?")
_TOKEN = re.compile(r"\S+")


@dataclass(frozen=True)
class _Occurrence:
    """One whole-word spelling of a form in the report, in its sentence `folded`.

    `refusal` is why it cannot count for any object; `covered` holds up to two
    distinct owners of the longer names that contain it (it is "part of" their name):
    enough to know whether one owner other than a given object covers it."""
    value: str
    folded: str
    left: int
    right: int
    refusal: str | None
    covered: tuple[str, ...]


# Why a name is kept out of the aliases. A name that several rows or rules keep out is
# reported with the first of these, in this order (the analyst's rejection before a rule).
DENIED = "denied"
WITHHELD_ORDER: tuple[str, ...] = (REJECTED_BY_ANALYST, DENIED, HELD_FOR_REVIEW, NOT_REVIEWED)


def _rank(reason: str) -> int:
    return WITHHELD_ORDER.index(reason) if reason in WITHHELD_ORDER else len(WITHHELD_ORDER)


def withheld_mapping(pairs: Iterable[tuple[str | None, str]]) -> dict[str, str]:
    """{name: reason} from (name, reason) pairs, as `withheld_entities` takes it. A missing or
    blank name is skipped; a name with several reasons keeps the first in WITHHELD_ORDER, so
    the result does not depend on the order of the pairs."""
    out: dict[str, str] = {}
    for name, reason in pairs:
        if isinstance(name, str) and name.strip():
            key = name.strip()
            if key not in out or _rank(reason) < _rank(out[key]):
                out[key] = reason
    return out


def _key(value: str) -> str:
    """Compare case, compatibility forms and whitespace."""
    return " ".join(normalize("NFKC", value).casefold().split())


def _wide(value: str) -> str:
    """The key that REFUSES a spelling: Stage 4b's merge key (case, compatibility
    forms, punctuation and spaces dropped). A name that normalises to nothing keeps
    its exact key, so two such names match only when they are equal. It never makes
    two spellings count as one ATT&CK form."""
    return _norm_name(normalize("NFKC", value).casefold()) or _key(value)


def _invisible(char: str) -> bool:
    return ((category(char).startswith("C") and char not in "\t\r\n")
            or 0xFE00 <= ord(char) <= 0xFE0F or 0xE0100 <= ord(char) <= 0xE01EF
            or char in "͏ᅟᅠ឴឵ㅤﾠ")


def _name_char(char: str) -> bool:
    """Do not match inside a word, a hyphenated name, or an invisible splice."""
    kind = category(char)
    return char.isalnum() or char == "_" or kind == "Pd" or kind.startswith("M") or _invisible(char)


def _at_boundary(text: str, offset: int, step: int) -> bool:
    if not 0 <= offset < len(text):
        return True
    if _name_char(text[offset]):
        return False
    farther = offset + step
    return not (text[offset] == "." and 0 <= farther < len(text) and _name_char(text[farther]))


def _fold(text: str) -> tuple[str, str]:
    """`text` with its whitespace folded, and its lowercase form of the same length,
    so that offsets carry over. Controls that Python's split counts as whitespace
    (U+001C) are kept apart, so they cannot join two words."""
    folded = " ".join("".join("\N{ZERO WIDTH SPACE}" if c.isspace() and _invisible(c) else c for c in text).split())
    return folded, "".join(c.lower() if len(c.lower()) == 1 else c for c in folded)


def _names(obj: Any) -> Iterator[str]:
    for prop in ("name", "aliases", "x_mitre_aliases"):
        value = field(obj, prop)
        if isinstance(value, str):
            yield value
        elif isinstance(value, (list, tuple)):
            yield from (name for name in value if isinstance(name, str))


def _spans(haystack: str, needle: str) -> Iterator[tuple[int, int]]:
    """Places where `needle` is written in `haystack` as whole words (both lowercase),
    in order of start."""
    at = haystack.find(needle)
    while at >= 0:
        end = at + len(needle)
        if _at_boundary(haystack, at - 1, -1) and _at_boundary(haystack, end, 1):
            yield at, end
        at = haystack.find(needle, at + 1)


def _matches(folded: str, lowered: str, trie: dict) -> Iterator[tuple[str, int, int]]:
    """(form, left, right) for each whole-word spelling of a trie form in a sentence."""
    for left, char in enumerate(lowered):
        if char not in trie or not _at_boundary(folded, left - 1, -1):
            continue
        branch = trie[char]
        right = left + 1
        while branch:
            form = branch.get("")
            if form is not None and _at_boundary(folded, right, 1):
                yield form, left, right
            if right == len(folded):
                break
            branch = branch.get(lowered[right], {})
            right += 1


def _spelling_refusal(raw: str, form: str, policy: Mapping[str, str]) -> str | None:
    """Why this spelling of an ATT&CK form cannot count, whatever object it is read for."""
    # A look-alike (the Kelvin sign) folds to the ASCII letter in lowercase: not published.
    if normalize("NFKC", raw) != raw:
        return "not_nfkc"
    if policy.get(form) == "CASE" and not raw[:1].isupper():
        return "generic_or_short"
    return None


def _in_url(tokens: list[tuple[int, int]], starts: list[int], left: int, right: int) -> bool:
    """Is one end of the spelling inside a token that contains '://'?"""
    for pos in (left, right - 1):
        i = bisect_right(starts, pos) - 1
        if i >= 0 and tokens[i][0] <= pos < tokens[i][1]:
            return True
    return False


def _keep_two(top: tuple[tuple[int, str], ...], end: int, owner: str) -> tuple[tuple[int, str], ...]:
    """The two largest ends (with their owners), one entry per owner."""
    ends = {o: e for e, o in top}
    ends[owner] = max(end, ends.get(owner, end))
    return tuple(sorted(((e, o) for o, e in ends.items()), reverse=True)[:2])


class _Cover:
    """Which owners have a longer name covering a span of the sentence.

    For each start, the two largest ends of distinct owners among the intervals
    starting at or before it: a covering owner is found with one bisect, so the
    cost is linear in the occurrences, whatever the number of names."""

    def __init__(self, intervals: list[tuple[int, int, str]]) -> None:
        self.starts: list[int] = []
        self.best: list[tuple[tuple[int, str], ...]] = []
        top: tuple[tuple[int, str], ...] = ()
        for start, end, owner in sorted(intervals):
            top = _keep_two(top, end, owner)
            self.starts.append(start)
            self.best.append(top)

    def covering(self, left: int, right: int) -> tuple[str, ...]:
        i = bisect_right(self.starts, left) - 1
        if i < 0:
            return ()
        return tuple(owner for end, owner in self.best[i] if end >= right)


def _occurrences(text: str, forms: Collection[str], blockers: Mapping[str, list[tuple[str, str]]],
                 policy: Mapping[str, str]) -> dict[str, list[_Occurrence]]:
    """Every whole-word spelling of `forms` in the report, by form, in text order.

    `blockers` maps a form to (owner, longer name) pairs: the names of objects in
    which the form is written as whole words."""
    trie: dict = {}
    for form in forms:
        branch = trie
        for char in form:
            branch = branch.setdefault(char, {})
        branch[""] = form
    found: dict[str, list[_Occurrence]] = defaultdict(list)
    for start, end in sentence_bounds(text):
        folded, lowered = _fold(text[start:end])
        matches = list(_matches(folded, lowered, trie))
        if not matches:
            continue
        tokens = [m.span() for m in _TOKEN.finditer(folded) if "://" in m.group()]
        starts = [s for s, _ in tokens]
        spans: dict[str, list[tuple[int, int]]] = {}
        covers: dict[str, _Cover] = {}
        for form, left, right in matches:
            if form not in covers:
                intervals: list[tuple[int, int, str]] = []
                for owner, name in blockers.get(form, ()):
                    if name not in spans:
                        spans[name] = list(_spans(lowered, name))
                    intervals.extend((s, e, owner) for s, e in spans[name])
                covers[form] = _Cover(intervals)
            refusal = _spelling_refusal(folded[left:right], form, policy)
            if refusal is None and _in_url(tokens, starts, left, right):
                refusal = "in_url"
            found[form].append(_Occurrence(folded[left:right], folded, left, right, refusal,
                                           covers[form].covering(left, right)))
    return found


def _blockers(forms: Collection[str], named: Iterable[tuple[str, str]]) -> dict[str, list[tuple[str, str]]]:
    """For each form, the longer names (owner, lowercase name) that contain it as whole words."""
    out: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for owner, name in named:
        for form in forms:
            if len(name) > len(form) and form in name and next(_spans(name, form), None) is not None:
                out[form].append((owner, name))
    return out


def _shipped_names(rows: Iterable[str]) -> dict[str, str]:
    """{probe: value} for the names a row carries. `value` is the name as it ships
    (`_fold`: no surrounding or inner runs of spaces, controls kept); `probe` is the
    same name without its invisible characters, which is what ATT&CK is asked about,
    so "Cozy Bear\\x85" still reaches its refusal (invisible) instead of vanishing."""
    values = {_fold(row)[0] for row in rows}
    shipped: dict[str, str] = {}
    # A clean spelling is kept over one with an invisible character, which is refused on its own.
    for value in sorted(values, key=lambda v: (any(map(_invisible, v)), v)):
        probe = value.replace("\N{ZERO WIDTH SPACE}", "")
        if probe:
            shipped.setdefault(probe, value)
    return shipped


def _reason_of(occurrence: _Occurrence, oid: str) -> str | None:
    if occurrence.refusal is not None:
        return occurrence.refusal
    return "part_of_other_name" if any(owner != oid for owner in occurrence.covered) else None


def _extract(occurrence: _Occurrence) -> str:
    """The sentence of the spelling, cut to SENTENCE_CAP characters on each side of it
    (always containing it), with "..." where it was cut."""
    lo = max(0, occurrence.left - SENTENCE_CAP)
    hi = min(len(occurrence.folded), occurrence.right + SENTENCE_CAP)
    return ("..." if lo else "") + occurrence.folded[lo:hi] + ("..." if hi < len(occurrence.folded) else "")


def collect_object_aliases(
    objects: list,
    registered_rows: Mapping[str, Collection[str]],
    report_text: str,
    ledger: MappingLedger,
    *,
    skip_ids: Collection[str],
    withheld_entities: Mapping[str, str] | None,
    held_names: Collection[str] = (),
    rejected_objects: Iterable[Any] = (),
    other_objects: Iterable[Any] = (),
) -> dict[str, list[str]]:
    """Alias lists, by STIX id, for the generated objects built from rows.

    `objects` is the bundle's objects and `registered_rows` maps each generated id
    to the names of the rows merged into it. Only those ids can change: a baseline
    object keeps its aliases as received, and so does any id in `skip_ids`.

    `withheld_entities` is the complete snapshot of the names that do not ship, each
    with its reason (WITHHELD_ORDER): the entity rows kept out and the deny rows.
    None means the snapshot is unknown: then only a spelling carried by a shipping
    row may become an alias, and another spelling is refused as `not_checked`.
    The pipeline run and the finalize pass a mapping; None is left to callers outside them.
    An empty mapping states that there is no such name.

    `held_names` (rows Stage 4 keeps out, held for review), `rejected_objects` (the
    baseline objects the analyst rejected) and `other_objects` (the shipping
    baseline objects, whose names are names of other objects) are known to Stage 4
    and do not depend on the snapshot.

    Returns only the ids that gain aliases, each list in alphabetical order. The
    ledger gets one entry per spelling considered, emitted or refused.
    """
    targets = {oid: obj for obj in objects if isinstance(oid := field(obj, "id"), str)
               and oid in registered_rows and oid not in skip_ids}
    if not targets:
        return {}
    shipped_of = {oid: _shipped_names(registered_rows[oid]) for oid in targets}
    withheld: dict[str, str] = {}
    sources = [*(withheld_entities or {}).items(),
               *((value, REJECTED_BY_ANALYST) for obj in rejected_objects for value in _names(obj)),
               *((value, HELD_FOR_REVIEW) for value in held_names)]
    for value, why in sources:      # the first reason in WITHHELD_ORDER, whatever the order of the sources
        key = _wide(value)
        if key not in withheld or _rank(why) < _rank(withheld[key]):
            withheld[key] = why

    owners: dict[str, set[str]] = defaultdict(set)
    named: list[tuple[str, str]] = []
    for obj in [*objects, *other_objects]:
        if isinstance(oid := field(obj, "id"), str):
            for value in _names(obj):
                owners[_wide(value)].add(oid)
                named.append((oid, _fold(value)[1]))

    known: dict[str, tuple[set[str], set[str]]] = {}
    for oid, obj in targets.items():
        probes, kind = shipped_of[oid], obj["type"]
        identity = {mid for probe in probes if (mid := mitre_id_for(probe, kind))}
        surfaces = set().union(*(alias_surface_forms(probe, kind) for probe in probes))
        known[oid] = (identity, {f for f in surfaces if attack_ids_for_surface(f) or _ATTACK_ID.fullmatch(f)})
    scan = set().union(*(forms for _, forms in known.values()))
    policy = gazetteer_policy.decisions()
    found = _occurrences(report_text, scan, _blockers(scan, named), policy) if scan else {}

    def refusal(oid: str, identity: set[str], row_keys: set[str], count: int, value: str, key: str) -> str | None:
        if normalize("NFKC", value) != value:
            return "not_nfkc"
        if any(map(_invisible, value)):
            return "invisible_characters"
        if len(key) < 3 or key in _GENERIC or policy.get(key) == "CONTEXT":
            return "generic_or_short"
        if _ATTACK_ID.fullmatch(key):
            return "attack_identifier"
        ids = attack_ids_for_surface(key)
        if len(ids) > 1 or len(identity) > 1:
            return "ambiguous_attack_name"
        wide = _wide(value)
        if wide in withheld:
            return withheld[wide]
        if ids != identity or owners.get(wide, set()) - {oid}:
            return "other_object_name"
        if policy.get(key) == "CASE" and not value[:1].isupper():
            return "generic_or_short"
        if withheld_entities is None and key not in row_keys:
            return "not_checked"
        if count >= MAX_OBJECT_ALIASES:
            return "alias_limit"
        return None

    def row_spelling(oid: str, identity: set[str], row_keys: set[str], key: str, values: list[str]) -> str:
        """The spelling a row key stands for: the first in sorted order that passes the guards
        which do not depend on the object's aliases, else the first. Independent of row order."""
        ordered = sorted(values)
        return next((v for v in ordered if refusal(oid, identity, row_keys, 0, v, key) is None), ordered[0])

    result: dict[str, list[str]] = {}
    for oid, obj in targets.items():
        identity, forms = known[oid]
        spellings: dict[str, list[str]] = defaultdict(list)
        for probe, value in shipped_of[oid].items():
            if attack_ids_for_surface(probe):
                spellings[_key(probe)].append(value)
        row_keys = {_key(probe) for probe in shipped_of[oid]}
        existing = {_key(value) for value in _names(obj)}     # the name is one of them
        aliases = list(field(obj, "aliases") or ())
        # Per key: (source, value, sentence, refusal already decided).
        proposals: dict[str, tuple[str, str, str, str | None]] = {}
        for form in sorted(forms):
            key = _key(form)
            occurrences = found.get(form, [])
            valid = next((o for o in occurrences if _reason_of(o, oid) is None), None)
            if valid is not None:
                proposals[key] = ("attack_text", valid.value, _extract(valid), None)
            elif key in spellings:
                proposals[key] = ("attack_row", row_spelling(oid, identity, row_keys, key, spellings[key]), "", None)
            elif occurrences:
                first = occurrences[0]
                proposals[key] = ("attack_text", first.value, _extract(first), _reason_of(first, oid))
        for key, (source, value, sentence, decided) in proposals.items():
            if key in existing:
                continue
            reason = decided or refusal(oid, identity, row_keys, len(aliases), value, key)
            ledger.object_alias(oid, value, source, sentence, reason)
            if reason is None:
                aliases.append(value)
                existing.add(key)
                result[oid] = sorted(aliases, key=lambda v: (_key(v), v))
    return result
