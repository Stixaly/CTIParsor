"""What a rebuild keeps of the bundle it replaces (#1848, ADR-0066 amendment).

A finalize builds the job's bundle again from its rows.  Stage 4 mints random
ids for relationships, the Report and processes, and stamps the build time on
the objects that carry dates, so two builds of unchanged rows never agree.
These functions give a rebuild back what did not change, from the stored bundle
and its ledger: the ids, `created`, the dates that were only the build's clock,
and the `modified` of an object that says the same.

Pure functions on JSON dicts: no database, no stix2.  A damaged previous bundle
or ledger gives no continuity and never raises.  Nothing is read from the
previous bundle but ids and the dates named here, so a rejected object cannot
come back.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

ENRICHMENT = "x_ctiparsor_enrichment"
BUILD_TIME = "build_time"

# What a build stamps with its clock or its verdict: not part of what an object says.
_CLOCK_KEYS = frozenset({"created", "modified", "x_ctiparsor_validation"})
# Two objects say the same when equal without these keys (rule 1).
_SAME_IGNORE = _CLOCK_KEYS - {"x_ctiparsor_validation"}
_IDENTITY_IGNORE = _CLOCK_KEYS | {"id"}
# A date the build sets from its clock, and the ledger key that records it.
_DATE_BASIS = (("published", "published_basis"), ("valid_from", "valid_from_basis"))


def keep_identity(doc: dict, ledger: dict | None, previous: object, previous_ledger: object,
                  *, untouched: frozenset[str]) -> None:
    """Give the new bundle the previous ids, `created` and build-time dates (in place).

    Run before Stage 5 judges the bundle.  `untouched` holds the ids of the baseline
    objects written as received: they are never changed, on either side."""
    old_objects = _objects(previous)
    old_ledger = _ledger_objects(previous_ledger)
    # An id the analyst's STIX bundle gave is that object's: once rejected, it goes to no other one.
    received = {oid for oid in old_ledger if _origin(old_ledger, oid) == "baseline"}
    givable = [o for o in old_objects if o["id"] not in received]

    processes = _unique_pairs(*_candidates(_objects(doc), old_objects, givable, frozenset({"process"}), untouched))
    _rename(doc, ledger, {new["id"]: old["id"] for new, old in processes})

    relationships = _relationship_pairs(_objects(doc), old_objects, givable, untouched)
    _rename(doc, ledger, {new["id"]: old["id"] for new, old in relationships})

    report = _report_pairs(_objects(doc), old_objects, _ledger_objects(ledger), old_ledger, untouched)
    _rename(doc, ledger, {new["id"]: old["id"] for new, old in report})

    old = {o["id"]: o for o in old_objects}
    new_ledger = _ledger_objects(ledger)
    for obj in _objects(doc):
        oid = obj["id"]
        prev = old.get(oid)
        if prev is None or oid in untouched:
            continue
        # `created`: the previous one, when it is not later than the new `modified`.
        prev_created = _instant(prev.get("created"))
        modified = _instant(obj.get("modified"))
        if (prev_created is not None and modified is not None
                and _instant(obj.get("created")) is not None and prev_created <= modified):
            obj["created"] = prev["created"]
        # The build's clock: the previous date when both ledgers say it was the build time.
        for key, basis in _DATE_BASIS:
            if (key in obj and isinstance(prev.get(key), str)
                    and _basis(new_ledger, oid, basis) == BUILD_TIME
                    and _basis(old_ledger, oid, basis) == BUILD_TIME):
                obj[key] = prev[key]


def keep_unchanged(doc: dict, previous: object, *, untouched: frozenset[str]) -> None:
    """Put back the previous `modified` of each object that says the same (in place).

    Run after the last stamp of the export, so the verdict counts here.  An object
    that changed keeps its new `modified`."""
    old = {o["id"]: o for o in _objects(previous)}
    for obj in _objects(doc):
        oid = obj["id"]
        prev = old.get(oid)
        if prev is None or oid in untouched:
            continue
        if _fingerprint(obj, _SAME_IGNORE) != _fingerprint(prev, _SAME_IGNORE):
            continue
        prev_modified, created = _instant(prev.get("modified")), _instant(obj.get("created"))
        if prev_modified is None or (created is not None and prev_modified < created):
            continue       # a damaged date, or one STIX refuses next to the `created` kept
        obj["modified"] = prev["modified"]
        enrichment, prev_enrichment = obj.get(ENRICHMENT), prev.get(ENRICHMENT)
        if (isinstance(enrichment, dict) and "built_at" in enrichment
                and isinstance(prev_enrichment, dict) and isinstance(prev_enrichment.get("built_at"), str)):
            enrichment["built_at"] = prev_enrichment["built_at"]


# ── Ids ──────────────────────────────────────────────────────────────────────

def _relationship_pairs(objects: list[dict], old_objects: list[dict], givable: list[dict],
                        untouched: frozenset[str]) -> list:
    """Relationships by (type, source, target), the ends as renamed so far."""
    news, olds = _candidates(objects, old_objects, givable, frozenset({"relationship"}), untouched)
    groups: dict[tuple, tuple[list, list]] = {}
    for obj in news:
        if (key := _triple(obj)) is not None:
            groups.setdefault(key, ([], []))[0].append(obj)
    for obj in olds:
        if (key := _triple(obj)) is not None:
            groups.setdefault(key, ([], []))[1].append(obj)
    pairs: list = []
    for new_side, old_side in groups.values():
        pairs.extend(_pair_duplicates(new_side, old_side))
    return pairs


def _report_pairs(objects: list[dict], old_objects: list[dict], ledger: dict[str, dict],
                  old_ledger: dict[str, dict], untouched: frozenset[str]) -> list:
    """Our own Report (ledger origin "report") takes the previous one's id, when each side has one."""
    news, olds = _candidates(objects, old_objects, old_objects, frozenset({"report"}), untouched)
    news = [o for o in news if _origin(ledger, o["id"]) == "report"]
    olds = [o for o in olds if _origin(old_ledger, o["id"]) == "report"]
    return [(news[0], olds[0])] if len(news) == 1 and len(olds) == 1 else []


def _candidates(objects: list[dict], old_objects: list[dict], givable: list[dict], types: frozenset[str],
                untouched: frozenset[str]) -> tuple[list[dict], list[dict]]:
    """The objects of `types` that may be renamed, on each side: an id held once, not
    held by the other bundle (an id both bundles hold is matched with itself), not untouched.
    `givable` holds the old objects whose id another object may take."""
    new_count = Counter(o["id"] for o in objects)
    old_count = Counter(o["id"] for o in old_objects)
    news = [o for o in objects if _of_type(o, types) and new_count[o["id"]] == 1
            and o["id"] not in old_count and o["id"] not in untouched]
    olds = [o for o in givable if _of_type(o, types) and old_count[o["id"]] == 1
            and o["id"] not in new_count and o["id"] not in untouched]
    return news, olds


def _unique_pairs(news: list[dict], olds: list[dict]) -> list:
    """Pairs that say the same apart from id, when the match is unique on both sides."""
    new_keys = [(_fingerprint(o, _IDENTITY_IGNORE), o) for o in news]
    old_keys = [(_fingerprint(o, _IDENTITY_IGNORE), o) for o in olds]
    new_count = Counter(key for key, _ in new_keys)
    old_count = Counter(key for key, _ in old_keys)
    old_of = {key: o for key, o in old_keys}
    return [(o, old_of[key]) for key, o in new_keys if new_count[key] == 1 and old_count[key] == 1]


def _pair_duplicates(news: list[dict], olds: list[dict]) -> list:
    """Relationships with the same triple: those that say the same apart from id first,
    then the one left on each side."""
    if len(news) == 1 and len(olds) == 1:
        return [(news[0], olds[0])]
    pairs: list = []
    same: dict[str, list[dict]] = {}
    for old in reversed(olds):
        same.setdefault(_fingerprint(old, _IDENTITY_IGNORE), []).append(old)
    unpaired: list[dict] = []
    for new in news:
        hits = same.get(_fingerprint(new, _IDENTITY_IGNORE))
        if hits:
            pairs.append((new, hits.pop()))
        else:
            unpaired.append(new)
    left = [old for hits in same.values() for old in hits]
    if len(unpaired) == 1 and len(left) == 1:
        pairs.append((unpaired[0], left[0]))
    return pairs


def _rename(doc: dict, ledger: dict | None, mapping: dict[str, str]) -> None:
    """Replace, in place, every string of `doc` and `ledger` that names a new id, dict keys too."""
    if not mapping:
        return
    renamed = _renamed(doc, mapping)
    doc.clear()
    doc.update(renamed)
    if isinstance(ledger, dict):
        renamed_ledger = _renamed(ledger, mapping)
        ledger.clear()
        ledger.update(renamed_ledger)


def _renamed(node: Any, mapping: dict[str, str]) -> Any:
    if isinstance(node, str):
        return mapping.get(node, node)
    if isinstance(node, list):
        return [_renamed(item, mapping) for item in node]
    if isinstance(node, dict):
        return {_renamed(key, mapping): _renamed(value, mapping) for key, value in node.items()}
    return node


# ── Comparison and reading ───────────────────────────────────────────────────

def _fingerprint(obj: dict, ignore: frozenset[str]) -> str:
    """The object as JSON, without `ignore` and the enrichment's `built_at`: equal strings say the same."""
    out = {k: v for k, v in obj.items() if k not in ignore}
    enrichment = out.get(ENRICHMENT)
    if isinstance(enrichment, dict) and "built_at" in enrichment:
        out[ENRICHMENT] = {k: v for k, v in enrichment.items() if k != "built_at"}
    return json.dumps(out, sort_keys=True, ensure_ascii=False)


def _objects(bundle: object) -> list[dict]:
    """The objects of a bundle that have a string id; none when the bundle is damaged."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        return []
    return [o for o in bundle["objects"] if isinstance(o, dict) and isinstance(o.get("id"), str) and o["id"]]


def _ledger_objects(ledger: object) -> dict[str, dict]:
    """The ledger's `objects` entries by id; none when the ledger is damaged."""
    if not isinstance(ledger, dict) or not isinstance(ledger.get("objects"), dict):
        return {}
    return {k: v for k, v in ledger["objects"].items() if isinstance(k, str) and isinstance(v, dict)}


def _origin(ledger: dict[str, dict], oid: str) -> object:
    return ledger.get(oid, {}).get("origin")


def _basis(ledger: dict[str, dict], oid: str, key: str) -> object:
    return ledger.get(oid, {}).get(key)


def _of_type(obj: dict, types: frozenset[str]) -> bool:
    return isinstance(obj.get("type"), str) and obj["type"] in types


def _triple(rel: dict) -> tuple[str, str, str] | None:
    kind, source, target = rel.get("relationship_type"), rel.get("source_ref"), rel.get("target_ref")
    if isinstance(kind, str) and isinstance(source, str) and isinstance(target, str):
        return kind, source, target
    return None


def _instant(value: object) -> datetime | None:
    """A STIX timestamp as an aware datetime; None when it is not one."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
