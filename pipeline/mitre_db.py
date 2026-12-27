"""
Lazy-loaded MITRE ATT&CK + CAPEC index.

Reads pipeline/data/mitre_index.json (built from enterprise-attack.json,
mobile-attack.json, ics-attack.json, and stix-capec.json) on first access and
caches the result for the lifetime of the process.
"""
from __future__ import annotations

import functools
import json
from pathlib import Path

# Initialize logging
from api.logging_config import get_logger
from pipeline import attack_data
from pipeline.regex_safety import compile_pattern

logger = get_logger(__name__)

_INDEX_PATH = Path(__file__).parent / "data" / "mitre_index.json"


@functools.lru_cache(maxsize=1)
def _load() -> dict:
    # Resolved outside the try: an unknown ATTACK_RELEASE must reach the caller.
    path = attack_data.resolve(_INDEX_PATH)
    if not path.exists():
        return {"techniques": [], "tactics": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.error(f"Could not load index: {e}")
        return {"techniques": [], "tactics": []}
    # Valid JSON is not enough: `null` or a list has no .get(), and every getter
    # would raise AttributeError on it.  Only an object with two lists is kept.
    if not isinstance(data, dict) or not all(
            isinstance(data.get(key, []), list) for key in ("techniques", "tactics")):
        logger.error(f"Index {path.name} is not an object with 'techniques' and 'tactics' lists; ignored")
        return {"techniques": [], "tactics": []}
    # lookup_by_id and search read every entry's id and name: an entry without them is dropped here,
    # not raised on at each lookup (#1633).
    for key in ("techniques", "tactics"):
        entries = data.get(key, [])
        kept = [e for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)
                and isinstance(e.get("name"), str)]
        if len(kept) != len(entries):
            logger.error(f"Index {path.name}: {len(entries) - len(kept)} {key} entries without a string id "
                         "and name ignored")
        data[key] = kept
    return data


def get_techniques() -> list[dict]:
    # .get() not [] — a valid-JSON-but-wrong-shape index (missing the key) would
    # otherwise KeyError-crash every caller (stage3c MITRE normalization, search).
    # A new list: the cached index is shared by the whole process, and a caller
    # that clears its result must not empty it for the others.  The dicts are
    # shared, not copied: read them, do not change them.
    """A new list of the technique records in the MITRE index. The dicts are shared with the cache:
    read them, do not change them."""
    return list(_load().get("techniques", []))


def get_tactics() -> list[dict]:
    # A new list, as get_techniques(): a caller that clears it must not empty the cache.
    """A new list of the tactic records in the MITRE index."""
    return list(_load().get("tactics", []))


def lookup_by_id(mitre_id: str) -> dict | None:
    """Return the index entry for a given ATT&CK / CAPEC ID (case-insensitive,
    surrounding spaces ignored).  A non-string (None) is not an id: None."""
    if not isinstance(mitre_id, str):
        return None
    mid = mitre_id.strip().upper()
    for entry in get_tactics():
        if entry["id"].upper() == mid:
            return entry
    for entry in get_techniques():
        if entry["id"].upper() == mid:
            return entry
    return None


def search(query: str, limit: int = 15) -> list[dict]:
    """
    Search techniques and tactics by ID prefix or name substring.
    Tactics and ID-prefix matches are ranked first.
    """
    if not isinstance(query, str):
        return []
    q = query.lower().strip()
    if not q:
        return []

    results: list[dict] = []
    seen: set[str] = set()

    all_entries = list(get_tactics()) + list(get_techniques())

    # 1. ID prefix matches
    for entry in all_entries:
        if entry["id"] in seen:
            continue
        if entry["id"].lower().startswith(q):
            results.append(entry)
            seen.add(entry["id"])

    # 2. Name contains
    for entry in all_entries:
        if entry["id"] in seen:
            continue
        if q in entry["name"].lower():
            results.append(entry)
            seen.add(entry["id"])

    return results[:limit]


_REVOKED_PATH = Path(__file__).parent / "data" / "attack_revoked.json"


class _Unreadable(Exception):
    """The revoked-id table cannot be used; str(e) is the reason."""


@functools.lru_cache(maxsize=1)
def _read_revoked() -> dict:
    """
    The revoked-id table, read once.  Raises _Unreadable for a missing, corrupt
    or non-object file (#995).  lru_cache keeps no exception, so a failed read
    is made again on the next call.
    """
    path = attack_data.resolve(_REVOKED_PATH)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _Unreadable(f"{path.name} unreadable: {type(exc).__name__}: {exc}") from exc
    if not isinstance(data, dict):
        raise _Unreadable(f"{path.name} is not a JSON object")
    return data


def _revoked() -> dict:
    """
    The revoked-id table, or {} when it cannot be read (logged here;
    revoked_error() says why).  Nothing is cached on a failure.
    """
    try:
        return _read_revoked()
    except _Unreadable as exc:
        logger.warning(f"[mitre_db] {exc}, revoked ids are not replaced")
        return {}


_revoked.cache_clear = _read_revoked.cache_clear  # type: ignore[attr-defined]


def revoked_error() -> str | None:
    """Why the revoked-id table cannot be read, or None when it can (#995)."""
    try:
        _read_revoked()
    except _Unreadable as exc:
        return str(exc)
    return None


def replacement_for(mitre_id: str) -> str | None:
    """The active technique a revoked ATT&CK id was replaced by, or None
    (`scripts/build_indexes.py --only revoked`)."""
    by = _revoked().get("revoked_by")
    if not isinstance(by, dict):
        return None
    table = {k.upper(): v for k, v in by.items()}
    return table.get((mitre_id or "").strip().upper())


def revoked_names() -> dict[str, str]:
    """Lower-cased name of a revoked Enterprise technique, no active one bearing
    it any more → its replacement's id ("impair defenses" → T1685)."""
    names = _revoked().get("names")
    return dict(names) if isinstance(names, dict) else {}


def available() -> bool:
    """Return True if the index file exists."""
    return attack_data.resolve(_INDEX_PATH).exists()


# An ATT&CK technique id: T1234, or a sub-technique T1234.001.  A tactic (TA…) and
# a CAPEC id are not technique ids.
_TECHNIQUE_ID = compile_pattern(r"T[0-9]{4}(?:\.[0-9]{3})?")

# The kill_chain_name of each ATT&CK domain, as MITRE's own STIX bundles write it.
_KILL_CHAIN_BY_DOMAIN = {
    "enterprise-attack": "mitre-attack",
    "mobile-attack": "mitre-mobile-attack",
    "ics-attack": "mitre-ics-attack",
}


def no_tactic_reason(mitre_id: str | None) -> str | None:
    """Why `technique_stix_fields` gives an attack-pattern no `kill_chain_phases` (#976), None when it gives
    one: `no_attack_id`, `tactic` (a TA… id), `not_attack` (a CAPEC id), `not_in_release` (the run's
    ATT&CK release does not hold the id), `release_without_tactic` or `no_index` (its index could not be read)."""
    mid = mitre_id.strip().upper() if isinstance(mitre_id, str) else ""
    if not mid:
        return "no_attack_id"
    if mid.startswith("TA"):
        return "tactic"
    if not (mid.isascii() and _TECHNIQUE_ID.fullmatch(mid)):
        return "not_attack"
    if technique_stix_fields(mid).get("kill_chain_phases"):
        return None
    if lookup_by_id(mid):
        return "release_without_tactic"
    return "not_in_release" if _load().get("techniques") else "no_index"


def technique_stix_fields(mitre_id: str | None) -> dict:
    """The `kill_chain_phases` and `x_mitre_*` properties of an ATT&CK technique,
    as MITRE's own bundle writes them (ADR-0107), from the run's ATT&CK release.

    Every tactic of the technique is returned, not only the one a report passage
    shows: a technique's tactics are a property of the technique, and the official
    bundle lists them all.  {} for a tactic (TA…), a CAPEC id, or an id the release
    does not hold — such an object ships with neither, as before.

    `x_mitre_platforms` is emitted only when the index record carries `platforms`
    (indexes built after ADR-0107; `scripts/build_indexes.py` records them).
    """
    if not isinstance(mitre_id, str):
        return {}
    mid = mitre_id.strip().upper()
    if not (mid.isascii() and _TECHNIQUE_ID.fullmatch(mid)):
        return {}
    entry = lookup_by_id(mid)
    if not entry:
        return {}
    phases = [p for p in (entry.get("tactics") or []) if isinstance(p, str) and p]
    domain = entry.get("domain") or ""
    out: dict = {}
    if phases:
        kill_chain = _KILL_CHAIN_BY_DOMAIN.get(domain, "mitre-attack")
        out["kill_chain_phases"] = [{"kill_chain_name": kill_chain, "phase_name": p}
                                    for p in phases]
    out["x_mitre_id"] = str(entry.get("id") or mid)
    out["x_mitre_is_subtechnique"] = bool(entry.get("is_subtechnique"))
    if domain:
        out["x_mitre_domains"] = [domain]
    platforms = entry.get("platforms")
    if isinstance(platforms, list):
        kept = [p for p in platforms if isinstance(p, str) and p]
        if kept:
            out["x_mitre_platforms"] = kept
    return out
