"""Informative consistency checks on a stored STIX bundle and mapping ledger."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from itertools import islice
from typing import Literal, NotRequired, TypedDict

from stix2.v21 import TLP_AMBER, TLP_GREEN, TLP_RED, TLP_WHITE

from pipeline.bundle_ledger import LEDGER_VERSION
from pipeline.stix_rel_spec import SCO_TYPES, SDO_TYPES

_RULES = ("L01", "L02", "L03", "L04", "L05", "L06", "L07", "L08", "L09")
# Measured 2026-12-14 on synthetic bundles: 50,000 objects (7,291,699 bytes)
# yielded 7,580,695 bytes of JSON uncapped and 110,072 bytes at 100 per rule.
# The 1,000-object bundle (145,299 bytes) yielded 151,634 bytes uncapped and
# 102,515 bytes at 100 per rule.
_MAX_FINDINGS_PER_RULE = 100
# Each object id a finding returns is cut past this length. A STIX id is its
# type, "--" and a 36-character UUID (about 70 characters for the longest
# STIX 2.1 type names); a longer one comes from a hostile or broken baseline
# bundle, and returned whole it let a 19 MB bundle make a 76 MB response
# (security review of #963). The cut id no longer names a graph node, so the
# panel shows it as text.
_MAX_ID_CHARS = 256

_TLP_IDS = frozenset({
    TLP_WHITE.id, TLP_GREEN.id, TLP_AMBER.id, TLP_RED.id,
    # OASIS TLP 2.0 marking definitions (the STIX library ships the four 1.0 IDs).
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
})
# Every top-level _ref / _refs property is checked by L01: a dangling reference
# breaks the bundle's graph whoever points at it, including the SCO reference
# fields (a network-traffic's src_ref / dst_ref to a rejected baseline
# observable, #1258), not only the SDO/SRO ones.  Standard TLP marking ids are
# exempt.  Nested extension references (archive-ext contains_refs, …) still
# count toward connectivity (L06), not L01.
_REFS = frozenset({
    "source_ref", "target_ref", "object_refs", "created_by_ref",
    "object_marking_refs", "sighting_of_ref", "where_sighted_refs",
    "analysis_sco_refs", "bcc_refs", "belongs_to_ref", "belongs_to_refs", "cc_refs",
    "child_refs", "contains_refs", "content_ref", "creator_user_ref", "dst_payload_ref",
    "dst_ref", "encapsulated_by_ref", "encapsulates_refs", "from_ref", "host_vm_ref",
    "image_ref", "installed_software_refs", "object_ref", "observed_data_refs",
    "opened_connection_refs", "operating_system_ref", "parent_directory_ref", "parent_ref",
    "raw_email_ref", "resolves_to_refs", "sample_ref", "sample_refs", "sender_ref",
    "src_payload_ref", "src_ref", "to_refs",
})
_L01_REFS = _REFS
_EXTENSION_REFS = {
    "file": ("archive-ext", "contains_refs"),
    "network-traffic": ("http-request-ext", "message_body_data_ref"),
    "process": ("windows-service-ext", "service_dll_refs"),
}
_REL_EXEMPT = {"report", "identity", "marking-definition", "extension-definition", "language-content"}
_INFERENCE_ORIGINS = frozenset({
    "completion_reference", "completion_transitive", "completion_long_distance",  # bundle_ledger
    "ioc_based_on", "ioc_association", "targeted_location", "embedded_rule_title",  # Stage 4
    "policy_pin",
})

Severity = Literal["warning", "info"]


class Finding(TypedDict):
    rule: str
    severity: Severity
    message: str
    object_ids: list[str]


class LintResult(TypedDict):
    findings: list[Finding]
    counts: dict[str, int]
    truncated: dict[str, bool]
    not_evaluated: dict[str, str]
    skipped_objects: int
    unparsable_dates: int
    bundle_error: NotRequired[str]


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _excerpt(value: str) -> str:
    # Shorten display text only; rule comparisons and result counts use the full values.
    return repr(value[:100] + ("…" if len(value) > 100 else ""))


def _references(field: str, value: object) -> Iterator[str]:
    if field.endswith("_refs"):
        if isinstance(value, list):
            yield from (ref for ref in value if isinstance(ref, str) and ref)
    elif isinstance(value, str) and value:
        yield value


def _nested_sco_references(obj: dict, kind: str) -> Iterator[str]:
    extension_spec = _EXTENSION_REFS.get(kind)
    extensions = obj.get("extensions")
    if extension_spec is not None and isinstance(extensions, dict):
        key, field = extension_spec
        extension = extensions.get(key)
        if isinstance(extension, dict):
            yield from _references(field, extension.get(field))
    if kind == "email-message":
        parts = obj.get("body_multipart")
        if isinstance(parts, list):
            for part in parts:
                if isinstance(part, dict):
                    yield from _references("body_raw_ref", part.get("body_raw_ref"))


def _date(value: object) -> tuple[datetime, bool, str] | None:
    if (
        not isinstance(value, str)
        or len(value) < 20
        or not value.endswith("Z")
        or value[4] != "-"
        or value[7] != "-"
        or value[10] != "T"
        or value[13] != ":"
        or value[16] != ":"
    ):
        return None
    hour, minute, seconds = value[11:13], value[14:16], value[17:19]
    clock = hour + minute + seconds
    if not clock.isascii() or not clock.isdecimal() or hour > "23" or minute > "59" or seconds > "60":
        return None

    fraction = ""
    if len(value) > 20:
        fraction = value[20:-1]
        if value[19] != "." or not fraction.isascii() or not fraction.isdecimal():
            return None

    leap_second = seconds == "60"
    try:
        second = datetime.fromisoformat(value[:17] + "59" if leap_second else value[:19])
    except ValueError:
        return None

    # Sort :60 after all fractions of :59, before the next minute. Comparing
    # fractional digits separately preserves STIX precision beyond microseconds.
    return second, leap_second, fraction.rstrip("0")


def _bounded_id(oid: str) -> str:
    """The id as a finding returns it: valid UTF-8, and cut past _MAX_ID_CHARS."""
    text = oid.encode("utf-8", "backslashreplace").decode("utf-8")
    if len(text) <= _MAX_ID_CHARS:
        return text
    return f"{text[:_MAX_ID_CHARS]}… ({len(text) - _MAX_ID_CHARS} chars cut)"


class _Findings:
    def __init__(self) -> None:
        self.items: list[Finding] = []
        self.counts = dict.fromkeys(_RULES, 0)

    def add(self, rule: str, severity: Severity, message: str, *ids: str) -> None:
        self.counts[rule] += 1
        if self.counts[rule] <= _MAX_FINDINGS_PER_RULE:
            self.items.append({
                "rule": rule, "severity": severity, "message": message,
                "object_ids": [_bounded_id(oid) for oid in ids],
            })


#: What the mapping ledger says of an attack-pattern without a tactic (pipeline/mitre_db.no_tactic_reason).
_NO_TACTIC = {
    "no_attack_id": "it has no ATT&CK id",
    "tactic": "its id is the one of a tactic",
    "not_attack": "its id is not an ATT&CK technique id",
    "not_in_release": "the ATT&CK release of the analysis does not hold its id",
    "release_without_tactic": "the ATT&CK release gives it none",
    "no_index": "the ATT&CK index could not be read during the analysis",
}


def _no_tactic_why(ledger: object, oid: str) -> str | None:
    """None for an object received in the baseline: its tactics are not CTIParsor's to give."""
    objects = ledger.get("objects") if isinstance(ledger, dict) else None
    entry = objects.get(oid) if isinstance(objects, dict) else None
    if isinstance(entry, dict) and entry.get("origin") == "baseline":
        return None
    reason = _text(entry.get("no_tactic")) if isinstance(entry, dict) else ""
    return _NO_TACTIC.get(reason, "the mapping ledger gives no reason")


def _check_name(found: _Findings, names: dict[str, dict[str, str]], oid: str, kind: str, name: str) -> None:
    normalized = " ".join(name.casefold().split())
    if not normalized:
        return
    types = names.setdefault(normalized, {})
    if kind in types:
        # #1200: L02 flags duplicate names of NAMED SDOs only (SDO_TYPES).  Two
        # `file` SCOs with the same `name` but different hashes are distinct
        # observables — the hash names the content — not a duplicate; SCOs with
        # a name (file, mutex, software…) never raise L02.  They still feed
        # L03 across types below.
        if kind in SDO_TYPES:
            found.add("L02", "warning", f"Duplicate {_excerpt(kind)} name {_excerpt(name)}.", types[kind], oid)
            return
    else:
        # Count distinct type pairs exactly, while only enumerating pairs that can
        # still be returned. Untrusted input can invent arbitrarily many types.
        remaining = max(0, _MAX_FINDINGS_PER_RULE - found.counts["L03"])
        for other_kind, other_id in islice(types.items(), remaining):
            severity: Severity = "info" if {kind, other_kind} == {"malware", "tool"} else "warning"
            found.add("L03", severity,
                      f"Name {_excerpt(name)} is shared by {_excerpt(other_kind)} and {_excerpt(kind)}.",
                      other_id, oid)
        found.counts["L03"] += max(0, len(types) - remaining)
    types[kind] = oid


def _check_dates(found: _Findings, obj: dict, oid: str, kind: str) -> int:
    pairs = [("first_seen", "last_seen")]
    if kind == "relationship":
        pairs.append(("start_time", "stop_time"))
    if kind == "indicator":
        pairs.append(("valid_from", "valid_until"))
    unparsable = 0
    for start, end in pairs:
        first = _date(obj[start]) if start in obj else None
        last = _date(obj[end]) if end in obj else None
        unparsable += int(start in obj and first is None) + int(end in obj and last is None)
        if first is not None and last is not None and (last < first or (last == first and end == "valid_until")):
            bound = "after" if end == "valid_until" else "on or after"
            found.add("L07", "warning", f"{end} must be {bound} {start}.", oid)
    return unparsable


def _ledger_parts(ledger: object) -> tuple[dict[str, str], list[tuple[str, str, str]]] | str:
    if ledger is None:
        return "Mapping ledger is unavailable."
    malformed = "Mapping ledger is malformed or has an unsupported version."
    if not isinstance(ledger, dict):
        return malformed
    version = ledger.get("version")
    if type(version) is not int or version != LEDGER_VERSION:
        return malformed
    objects, relationships = ledger.get("objects"), ledger.get("relationships")
    if not isinstance(objects, dict) or not isinstance(relationships, list):
        return malformed

    origins = {}
    for oid, entry in objects.items():
        if not isinstance(oid, str) or not isinstance(entry, dict) or not _text(entry.get("origin")):
            return malformed
        origins[oid] = entry["origin"]

    downgrades = []
    for row in relationships:
        if not isinstance(row, dict) or not isinstance(row.get("changes"), list):
            return malformed
        oid = row.get("stix_id")
        if oid is not None and not isinstance(oid, str):
            return malformed
        for change in row["changes"]:
            if not isinstance(change, dict) or not _text(change.get("kind")):
                return malformed
            if change["kind"] == "verb":
                original, target, reason = change.get("from"), change.get("to"), change.get("reason")
                if not isinstance(original, str) or not isinstance(target, str) or not isinstance(reason, str):
                    return malformed
                if target == "related-to":
                    downgrades.append((_text(oid), original, reason))
    return origins, downgrades


def linked_ids(objects_by_id: dict[str, tuple[str, dict]]) -> set[str]:
    """The ids a relationship or a sighting names: L06 counts them as linked.  #1394 reads the same set, so
    the review's unlinked-malware filter and this rule agree on what is related."""
    linked: set[str] = set()
    for kind, obj in objects_by_id.values():
        if kind == "relationship":
            source, verb, target = (_text(obj.get(key)) for key in ("source_ref", "relationship_type", "target_ref"))
            if source and verb and target:
                linked.update((source, target))
        elif kind == "sighting":
            for field in ("sighting_of_ref", "where_sighted_refs", "observed_data_refs"):
                linked.update(_references(field, obj.get(field)))
    return linked


def lint_bundle(bundle: object, ledger: object) -> LintResult:
    """Index the bundle and check each distinct object. Neither input is modified."""
    found = _Findings()
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        if not isinstance(bundle, dict):
            bundle_error = "bundle is not an object"
        elif "objects" not in bundle:
            bundle_error = "objects is missing"
        else:
            bundle_error = "objects is not a list"
        return {
            "bundle_error": bundle_error,
            "findings": [],
            "counts": found.counts,
            "truncated": dict.fromkeys(_RULES, False),
            "not_evaluated": dict.fromkeys(_RULES, bundle_error),
            "skipped_objects": 0,
            "unparsable_dates": 0,
        }

    objects_by_id: dict[str, tuple[str, dict]] = {}
    skipped = 0
    for obj in objects:
        if not isinstance(obj, dict):
            skipped += 1
            continue
        oid, kind = _text(obj.get("id")), _text(obj.get("type"))
        if not oid or not kind:
            skipped += 1
            continue
        # Match the graph's ID lookup: the last usable version in bundle order wins.
        objects_by_id[oid] = (kind, obj)

    not_evaluated: dict[str, str] = {}
    ledger_parts = _ledger_parts(ledger)
    origins: dict[str, str] | None = None
    if isinstance(ledger_parts, str):
        not_evaluated = dict.fromkeys(("L04", "L08"), ledger_parts)
    else:
        origins, downgrades = ledger_parts
        for oid, original, reason in downgrades:
            found.add("L04", "info",
                      f"Relationship verb {_excerpt(original)} changed to related-to ({_excerpt(reason)}).",
                      *((oid,) if oid else ()))

    names: dict[str, dict[str, str]] = {}
    triples: dict[tuple[str, str, str], str] = {}
    references: list[tuple[str, str, str]] = []
    referenced: set[str] = set()
    based_on: list[tuple[str, str]] = []
    unparsable = 0

    for oid, (kind, obj) in objects_by_id.items():
        _check_name(found, names, oid, kind, _text(obj.get("name")))
        unparsable += _check_dates(found, obj, oid, kind)

        for field in obj:
            if field not in _REFS:
                continue
            for ref in _references(field, obj[field]):
                if ref != oid:
                    referenced.add(ref)
                if field in _L01_REFS and ref not in _TLP_IDS:
                    references.append((oid, field, ref))
        # A granular marking is a reference too, as bundle_export and baseline_stix read it (#1618).
        granular = obj.get("granular_markings")
        marked: set[str] = set()
        for entry in granular if isinstance(granular, list) else ():
            marking = entry.get("marking_ref") if isinstance(entry, dict) else None
            if isinstance(marking, str) and marking and marking not in _TLP_IDS:
                marked.add(marking)
        references += [(oid, "granular_markings", ref) for ref in sorted(marked)]
        referenced.update(ref for ref in _nested_sco_references(obj, kind) if ref != oid)

        if kind == "attack-pattern" and not obj.get("kill_chain_phases"):
            why = _no_tactic_why(ledger, oid)
            if why is not None:
                found.add("L09", "info", f"Technique without a tactic: {why}.", oid)

        if kind == "relationship":
            source, verb, target = (_text(obj.get(key)) for key in ("source_ref", "relationship_type", "target_ref"))
            if source and verb and target:
                triple = (source, verb, target)
                prior = triples.get(triple)
                if prior is not None:
                    found.add("L05", "warning", "Duplicate relationship.", prior, oid)
                else:
                    inverse = triples.get((target, verb, source))
                    if inverse is not None:
                        found.add("L05", "info", "Same relationship verb in the opposite direction.", inverse, oid)
                    triples[triple] = oid
                    if verb == "based-on":
                        based_on.append((source, target))
            origin = origins.get(oid) if origins is not None else None
            if (origins is not None and origin != "baseline" and origin not in _INFERENCE_ORIGINS
                    and not _text(obj.get("x_evidence_label")).strip()):
                found.add("L08", "info", "Relationship has no evidence label or recorded inference origin.", oid)

    for oid, field, ref in references:
        if ref not in objects_by_id:
            found.add("L01", "warning", f"{field} points to missing object {_excerpt(ref)}.", oid)
    indicators_with_sco = {
        source for source, target in based_on if target in objects_by_id and objects_by_id[target][0] in SCO_TYPES
    }
    linked = linked_ids(objects_by_id)
    for oid, (kind, obj) in objects_by_id.items():
        if kind == "indicator" and obj.get("pattern_type") == "stix" and oid not in indicators_with_sco:
            found.add("L06", "info", "Indicator has no based-on relationship to an observable.", oid)
        if kind in SCO_TYPES and oid not in referenced:
            found.add("L06", "info", "Observable is not referenced.", oid)
        if kind in SDO_TYPES and kind not in _REL_EXEMPT and oid not in linked:
            found.add("L06", "info", "Domain object has no relationship.", oid)

    return {
        "findings": found.items,
        "counts": found.counts,
        "truncated": {rule: count > _MAX_FINDINGS_PER_RULE for rule, count in found.counts.items()},
        "not_evaluated": not_evaluated,
        "skipped_objects": skipped,
        "unparsable_dates": unparsable,
    }
