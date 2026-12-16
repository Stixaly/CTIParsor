"""Ground STIX aliases after the Stage 4 graph and its descriptions are settled."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from unicodedata import category, normalize

from pipeline import gazetteer_policy
from pipeline.aliases import (
    alias_surface_forms,
    attack_alias_index_available,
    attack_ids_for_surface,
    mitre_id_for,
    technique_id_for,
)
from pipeline.bundle_ledger import MappingLedger
from pipeline.evidence_span import sentence_bounds
from pipeline.stage2g_alias_list import iter_alias_lists, split_alias_parts
from pipeline.stage3_llm import _GENERIC_ACTOR_TERMS, _GENERIC_MALWARE_TERMS
from pipeline.stix_access import field

# The largest group in the shipped gazetteer has 16 spellings including its name.
MAX_OBJECT_ALIASES = 16
# The longest shipped ATT&CK spelling is 31 characters. The explicit-list
# grammar can otherwise capture an arbitrarily long single word.
_MAX_ALIAS_LENGTH = 64
_QUOTE_LIMIT = 400
_GENERIC = _GENERIC_ACTOR_TERMS | _GENERIC_MALWARE_TERMS | {
    "actor", "threat actor", "group", "the group", "tool", "the tool", "apt", "bear",
    "also", "and", "aka", "known", "tracked", "formerly",
}
_INTRODUCTIONS = {"", "the threat actor", "the group", "the malware", "the tool"}


@dataclass(frozen=True)
class Candidate:
    value: str
    source: str
    sentence: str = ""
    reason: str | None = None


def _key(value: str) -> str:
    """Compare case, compatibility forms and whitespace for collision checks."""
    return " ".join(normalize("NFKC", value).casefold().split())


def _invisible(char: str) -> bool:
    return ((category(char).startswith("C") and char not in "\t\r\n")
            or 0xFE00 <= ord(char) <= 0xFE0F or 0xE0100 <= ord(char) <= 0xE01EF
            or char in "\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0")


def _name_char(char: str) -> bool:
    """Do not match inside a word, hyphenated name, or invisible splice."""
    kind = category(char)
    return char.isalnum() or char == "_" or kind == "Pd" or kind.startswith("M") or _invisible(char)


def _at_boundary(text: str, offset: int, step: int) -> bool:
    if not 0 <= offset < len(text):
        return True
    if _name_char(text[offset]):
        return False
    farther = offset + step
    return not (text[offset] == "." and 0 <= farther < len(text) and _name_char(text[farther]))


def _names(obj: Any) -> Iterator[str]:
    for prop in ("name", "aliases", "x_mitre_aliases"):
        value = field(obj, prop)
        if isinstance(value, str):
            yield value
        elif isinstance(value, (list, tuple)):
            yield from (name for name in value if isinstance(name, str))


def _ids_and_surfaces(rows: Collection[str], kind: str) -> tuple[set[str], set[str]]:
    ids, surfaces = set(), set()
    for row in rows:
        identity = mitre_id_for(row, kind)
        if identity:
            ids.add(identity)
        surfaces.update(alias_surface_forms(row, kind))
    return ids, surfaces


def _attested_forms(text: str, bounds: list[tuple[int, int]],
                    surfaces: Collection[str]) -> dict[str, Candidate]:
    """Index the report once with a trie of ATT&CK spellings for shipped rows."""
    trie: dict = {}
    for form in surfaces:
        branch = trie
        for char in form:
            branch = branch.setdefault(char, {})
        branch[""] = form
    found: dict[str, Candidate] = {}
    if not trie:
        return found
    policy = gazetteer_policy.decisions()
    for start, end in bounds:
        raw_sentence = text[start:end]
        # Python's split considers controls such as U+001C whitespace.
        # Leave those out of the whitespace fold so they cannot join a name.
        sentence = " ".join("".join(
            "\u200b" if c.isspace() and _invisible(c) else c for c in raw_sentence
        ).split())
        # Preserve offsets when Python's lowercase mapping expands one code point.
        lowered = "".join(c if len(c.lower()) != 1 else c.lower() for c in sentence)
        for left, char in enumerate(lowered):
            if char not in trie or not _at_boundary(sentence, left - 1, -1):
                continue
            branch = trie[char]
            right = left + 1
            while branch:
                form = branch.get("")
                if (form is not None and _at_boundary(sentence, right, 1)
                        and (form not in found or (policy.get(form) == "CASE" and sentence[left].isupper()
                                                  and not found[form].value[0].isupper()))):
                    quote_start = max(0, left - _QUOTE_LIMIT // 2) if right > _QUOTE_LIMIT else 0
                    found[form] = Candidate(
                        sentence[left:right], "attack_text", sentence[quote_start:quote_start + _QUOTE_LIMIT],
                    )
                if right == len(sentence):
                    break
                branch = branch.get(lowered[right], {})
                right += 1
    return found


def _explicit_candidates(
    text: str, bounds: list[tuple[int, int]], owners: Mapping[str, set[str]],
) -> Iterator[tuple[str, Candidate]]:
    """Check Stage 2g matches for a standalone assertion and an exact anchor."""
    sentence = 0
    alias_sentence = 0
    for match in iter_alias_lists(text, linear_only=True):
        while sentence + 1 < len(bounds) and bounds[sentence][1] <= match.start:
            sentence += 1
        anchor_sentence = sentence
        while anchor_sentence + 1 < len(bounds) and bounds[anchor_sentence][1] < match.anchor_end:
            anchor_sentence += 1
        start, end = bounds[anchor_sentence]
        anchor_start = max(start, match.start)
        # Restrict the prefix to neutral introductions. In particular "unlike X"
        # cannot transfer the name of the subject of the sentence to X.
        if anchor_start - start > 20 or _key(text[start:anchor_start]) not in _INTRODUCTIONS:
            continue
        raw_anchor = text[anchor_start:match.anchor_end]
        anchor = raw_anchor.rstrip(".")
        key = _key(anchor)
        if (any(map(_invisible, raw_anchor))
                or len(attack_ids_for_surface(anchor) | attack_ids_for_surface(key)) > 1):
            continue
        anchor_ids = owners.get(key)
        if not anchor_ids or len(anchor_ids) != 1:
            continue
        oid = next(iter(anchor_ids))
        aliases_end = match.aliases_end
        inline = aliases_end == match.end
        if inline:
            while alias_sentence + 1 < len(bounds) and bounds[alias_sentence][1] <= match.aliases_start:
                alias_sentence += 1
            # Stage 2g may consume the next sentence's capitalized words: its
            # tokens allow dots. Only the sentence making the claim is evidence.
            claim_end = bounds[alias_sentence][1]
            aliases_end = min(aliases_end, claim_end)
        else:
            claim_end = max(end, match.end)
        quote = text[start:min(claim_end, start + _QUOTE_LIMIT)]
        raw = text[match.aliases_start:aliases_end]
        for part in split_alias_parts(raw, match.masked_aliases[:len(raw)]):
            value = " ".join(part.split()).strip(".,;:'\"")
            if value:
                reason = "invisible_characters" if any(map(_invisible, part)) else None
                if len(value) > _MAX_ALIAS_LENGTH:
                    yield oid, Candidate(value[:_MAX_ALIAS_LENGTH] + "…", "explicit_text", quote,
                                         reason or "alias_too_long")
                    continue
                if inline and aliases_end < len(text) and _name_char(text[aliases_end]):
                    reason = reason or "not_a_name"
                yield oid, Candidate(value, "explicit_text", quote, reason)


def _basic_refusal(candidate: Candidate, key: str) -> str | None:
    value = candidate.value
    if candidate.reason:
        return candidate.reason
    if any(map(_invisible, value)):
        return "invisible_characters"
    if len(key) < 3 or key in _GENERIC or gazetteer_policy.decisions().get(key) == "CONTEXT":
        return "generic_or_short"
    prefix = key.removeprefix("ta") if key.startswith("ta") else key[1:]
    core, dot, sub = prefix.partition(".")
    if (key[0] in "gst" and len(core) == 4 and core.isascii() and core.isdigit()
            and (not dot or (len(sub) == 3 and sub.isascii() and sub.isdigit()))):
        return "attack_identifier"
    if candidate.source == "explicit_text" and (
        not value[0].isupper() or len(value.split()) > 4
        or any(not word[0].isupper() and not word[0].isdecimal() for word in value.split())
        or any(not (c.isalnum() or category(c).startswith("M") or c in " _-.&'’") for c in value)
    ):
        return "not_a_name"
    return None


def collect_object_aliases(
    objects: list,
    registered_rows: Mapping[str, Collection[str]],
    report_text: str,
    ledger: MappingLedger,
    *,
    skip_ids: Collection[str],
    withheld_entities: Mapping[str, str] | None,
    held_names: Collection[str] = (),
    excluded_objects: Collection[Any] = (),
) -> dict[str, list[str]]:
    """Return alias updates for shipped, generated objects (never for a baseline object).

    With no review snapshot, a text-only candidate may be a missing rejected or
    held row. Only names from a shipping row can be exported in that case.
    """
    targets = {oid: obj for obj in objects if isinstance(oid := field(obj, "id"), str)
               and oid in registered_rows and oid not in skip_ids}
    if not targets:
        return {}
    withheld = {_key(value): reason for value, reason in (withheld_entities or {}).items()}
    for obj in excluded_objects:
        for value in _names(obj):
            withheld.setdefault(_key(value), "rejected_by_analyst")
    for value in held_names:
        withheld.setdefault(_key(value), "held_for_review")

    owners: dict[str, set[str]] = defaultdict(set)
    for obj in objects:
        if isinstance(oid := field(obj, "id"), str):
            for name in _names(obj):
                owners[_key(name)].add(oid)
    known = {oid: _ids_and_surfaces(registered_rows[oid], obj["type"])
             for oid, obj in targets.items()}
    for oid, (_, forms) in known.items():
        for form in forms:
            if len(attack_ids_for_surface(form)) == 1:
                owners[_key(form)].add(oid)

    bounds = sentence_bounds(report_text)
    forms_in_text = _attested_forms(report_text, bounds, {
        form for _, forms in known.values() for form in forms if attack_ids_for_surface(form)
        or (len(form) == 5 and form[0] in "gs" and form[1:].isdigit())
    })
    explicit: dict[str, dict[str, Candidate]] = defaultdict(dict)
    for oid, candidate in _explicit_candidates(report_text, bounds, owners):
        if oid in targets:
            explicit[oid].setdefault(_key(candidate.value), candidate)
    for oid, candidates in explicit.items():
        for key, candidate in candidates.items():
            if candidate.reason is None:
                owners[key].add(oid)

    result: dict[str, list[str]] = {}
    for oid, obj in targets.items():
        identity, forms = known[oid]
        name = _key(obj["name"])
        row_keys = {_key(row) for row in registered_rows[oid]}
        existing = {_key(value) for value in _names(obj)}
        aliases = list(field(obj, "aliases") or ())
        proposed = [forms_in_text[form] for form in sorted(forms & forms_in_text.keys())]
        proposed.extend(Candidate(row, "attack_row") for row in registered_rows[oid] if
                        row.lower().strip() not in forms_in_text and attack_ids_for_surface(row))
        proposed.extend(explicit[oid].values())
        seen: set[tuple[str, str]] = set()
        for candidate in proposed:
            key = _key(candidate.value)
            if key == name or key in existing or (key, candidate.source) in seen:
                continue
            seen.add((key, candidate.source))
            ids = attack_ids_for_surface(candidate.value) | attack_ids_for_surface(key)
            reason = _basic_refusal(candidate, key)
            if len(ids) > 1 and reason in {None, "generic_or_short", "not_a_name"}:
                reason = "ambiguous_attack_name"
            if reason is None:
                if key in withheld:
                    reason = withheld[key]
                elif len(identity) > 1:
                    reason = "ambiguous_attack_name"
                elif owners.get(key, {oid}) != {oid} or (ids and ids != identity):
                    reason = "other_object_name"
                elif (candidate.source == "attack_text" and gazetteer_policy.decisions().get(key) == "CASE"
                      and not candidate.value[0].isupper()):
                    reason = "generic_or_short"
                elif candidate.source == "explicit_text" and (
                    not attack_alias_index_available() or (not ids and technique_id_for(key))
                ):
                    reason = "unchecked_attack_name" if not attack_alias_index_available() else "other_object_name"
                elif withheld_entities is None and key not in row_keys:
                    reason = "entity_review_unavailable"
                elif len(aliases) >= MAX_OBJECT_ALIASES:
                    reason = "alias_limit"
            ledger.object_alias(oid, candidate.value, candidate.source, candidate.sentence, reason)
            if reason is None:
                aliases.append(candidate.value)
                existing.add(key)
                result[oid] = sorted(aliases, key=_key)
    return result
