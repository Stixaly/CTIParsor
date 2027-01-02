"""
Alias canonicalisation for named entities (ADR-0012).

Problem observed via the grounding benchmark (tests/eval_pipeline.py -b grounding):
relationships like `OilRig targets Israel` are flagged as ungrounded because the
report text names the group by a DIFFERENT alias ("APT34"), while the pipeline
emitted the MITRE *canonical* name ("OilRig").  The relationship is real — only
the surface form differs.  The same mismatch inflates dedup (OilRig and APT34
become two separate STIX nodes).

This module builds an offline alias index from the shipped gazetteer
(pipeline/data/gazetteer.json), which already stores every MITRE surface form
(`name`) alongside its `canonical` name and `mitre_id`.  Entries that share a
`mitre_id` are aliases of one another.

Public API:
  mitre_id_for(name, stix_type=None)        -> canonical MITRE id ("G0049") or None
  canonical_name(name, stix_type=None)      -> canonical display name ("OilRig"); identity if unknown
  alias_surface_forms(name, stix_type=None) -> {every known surface form + the MITRE id}, lowercased
  type_conflict(name, stix_type)            -> [(id, type)] the name denotes in the other family, or []

All lookups are case-insensitive.  Unknown names pass through unchanged, so this
is safe to apply blindly.

A surface form can denote several MITRE objects (23 in the shipped gazetteer:
"snake" is both the Turla group G0010 and the Uroburos malware S0022). Callers
should pass the STIX type they are about to create. An ambiguous form which the
type cannot narrow resolves to nothing and passes through unchanged (ADR-0021).

A form never resolves across families: a threat actor is not renamed after
software, nor software after an actor.  "LockBit Black" asked for as a
threat-actor used to become "LockBit 3.0", the malware S1202; OpenCTI derives
the id from type and name, so it created a threat-actor "LockBit 3.0" beside
the malware (audit B 8.1.8).  The name now stays as written and
`type_conflict` tells the caller what MITRE calls it.  Malware and tool stay
one family: MITRE files both as software, and the extractors mix them up.
"""
from __future__ import annotations

import functools
import json
from pathlib import Path

from api.logging_config import get_logger
from pipeline import attack_data

logger = get_logger(__name__)

_GAZETTEER = Path(__file__).parent / "data" / "gazetteer.json"
_MITRE_INDEX = Path(__file__).parent / "data" / "mitre_index.json"

#: STIX type -> the gazetteer `entity_type` values that may denote it.
#:
#: Used ONLY to break a tie between several MITRE ids sharing one surface form
#: (ADR-0021). It is never used to reject an unambiguous match, so a name the
#: extractor classified as `malware` while the gazetteer calls it a `tool` still
#: canonicalises exactly as before.
_STIX_TYPE_TO_ENTITY_TYPES: dict[str, frozenset[str]] = {
    "threat-actor": frozenset({"threat_actor"}),
    "intrusion-set": frozenset({"threat_actor"}),
    "malware": frozenset({"malware"}),
    "tool": frozenset({"tool"}),
}

#: The family of a STIX type and of a gazetteer `entity_type`: a form resolves
#: only within its family (see the module docstring).
_STIX_FAMILY = {"threat-actor": "actor", "intrusion-set": "actor", "malware": "software", "tool": "software"}
_ENTITY_FAMILY = {"threat_actor": "actor", "malware": "software", "tool": "software"}


def _other_family(mid: str, stix_type: str | None, id2entity_type: dict[str, str]) -> bool:
    """Is MITRE object `mid` of another family than `stix_type`?  False when
    either side is unknown: no type asked, or no type recorded."""
    wanted = _STIX_FAMILY.get((stix_type or "").strip().lower())
    found = _ENTITY_FAMILY.get(id2entity_type.get(mid, ""))
    return bool(wanted and found and wanted != found)


@functools.lru_cache(maxsize=1)
def _load() -> tuple[
    dict[str, set[str]], dict[str, str], dict[str, set[str]], dict[str, str]
]:
    """Return (name2ids, id2canonical, id2surfaces, id2entity_type)."""
    name2ids: dict[str, set[str]] = {}
    id2canonical: dict[str, str] = {}
    id2surfaces: dict[str, set[str]] = {}
    id2entity_type: dict[str, str] = {}

    # Resolved outside the try: an unknown ATTACK_RELEASE is a ValueError too.
    path = attack_data.resolve(_GAZETTEER)
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        # Every name then stays as the extractor wrote it, for the whole process.
        logger.error(f"[aliases] {path.name} unreadable, no alias is resolved: "
                     f"{type(exc).__name__}: {exc}")
        return name2ids, id2canonical, id2surfaces, id2entity_type

    for e in entries:
        if not isinstance(e, dict):
            continue
        mid = e.get("mitre_id")
        if not isinstance(mid, str) or not mid.strip():
            continue
        mid = mid.strip()
        name = (e.get("name") or "").lower().strip()
        canonical = (e.get("canonical") or "").strip()
        entity_type = e.get("entity_type")

        id2surfaces.setdefault(mid, set())
        if name:
            name2ids.setdefault(name, set()).add(mid)
            id2surfaces[mid].add(name)
        if canonical:
            c_lower = canonical.lower().strip()
            name2ids.setdefault(c_lower, set()).add(mid)
            id2surfaces[mid].add(c_lower)
            # First-seen canonical wins (gazetteer lists canonical consistently).
            id2canonical.setdefault(mid, canonical)

        if isinstance(entity_type, str) and entity_type.strip():
            id2entity_type[mid] = entity_type.lower().strip()

    return name2ids, id2canonical, id2surfaces, id2entity_type


def _resolve(name: str, stix_type: str | None) -> str | None:
    """The single MITRE id *name* denotes, or None when that is not decidable.

    An unambiguous surface form resolves within *stix_type*'s family (actor,
    software); a form carried by several ids is narrowed by type, and resolves
    to None when the type is absent or still leaves more than one candidate
    (ADR-0021).
    """
    if not isinstance(name, str) or not name:
        return None
    key = name.lower().strip()
    if not key:
        return None
    name2ids, _, _, id2entity_type = _load()
    ids = name2ids.get(key)
    if not ids:
        return None
    if len(ids) == 1:
        mid = next(iter(ids))
        return None if _other_family(mid, stix_type, id2entity_type) else mid
    if stix_type is None or not isinstance(stix_type, str):
        return None
    wanted = _STIX_TYPE_TO_ENTITY_TYPES.get(stix_type.strip().lower())
    if not wanted:
        return None
    matches = sorted(i for i in ids if id2entity_type.get(i) in wanted)
    if len(matches) == 1:
        return matches[0]
    return None


def mitre_id_for(name: str, stix_type: str | None = None) -> str | None:
    """Canonical MITRE id for a name/alias, or None if unknown."""
    return _resolve(name, stix_type)


def attack_ids_for_surface(name: str) -> frozenset[str]:
    """All ATT&CK identities a surface form can denote, without type narrowing."""
    return frozenset(_load()[0].get(name.lower().strip(), ()))


def attack_entry_for_id(attack_id: str) -> tuple[str, str] | None:
    """(canonical name, gazetteer entity_type) of a MITRE group or software id ("G0007"), or None
    when the gazetteer holds no such id.  An unreadable gazetteer gives None too: the caller asks
    stage2b_gazetteer.load_error() to tell the two apart (#1395)."""
    mid = (attack_id or "").strip().upper()
    _, id2canonical, _, id2entity_type = _load()
    canonical = id2canonical.get(mid)
    entity_type = id2entity_type.get(mid)
    if canonical is None or entity_type is None:
        return None
    return canonical, entity_type


def canonical_name(name: str, stix_type: str | None = None) -> str:
    """Canonical display name for a name/alias; returns *name* unchanged if unknown."""
    if not name:
        return name
    mid = _resolve(name, stix_type)
    if mid:
        _, id2canonical, _, _ = _load()
        return id2canonical.get(mid, name)
    return name


def alias_surface_forms(name: str, stix_type: str | None = None) -> set[str]:
    """Every known surface form for *name* (all aliases sharing its MITRE id),
    plus the MITRE id itself, lowercased.  Always includes *name* itself."""
    forms = {name.lower().strip()} if isinstance(name, str) and name else set()
    mid = _resolve(name, stix_type)
    if mid:
        _, _, id2surfaces, _ = _load()
        forms |= id2surfaces.get(mid, set())
        forms.add(mid.lower())
    return forms


def type_conflict(name: str, stix_type: str) -> list[tuple[str, str]]:
    """The MITRE objects *name* denotes in the other family than *stix_type*,
    as (id, gazetteer type), when it denotes none in its own: what the review
    shows beside an actor named after a malware.  [] otherwise."""
    if not isinstance(name, str) or not name.strip():
        return []
    name2ids, _, _, id2entity_type = _load()
    ids = sorted(name2ids.get(name.lower().strip(), ()))
    other = [(i, id2entity_type[i]) for i in ids if _other_family(i, stix_type, id2entity_type)]
    return other if len(other) == len(ids) else []


# ── MITRE ATT&CK technique name ↔ ID ──────────────────────────────────────────

# Precedence of a domain when one name is shared ("Phishing": T1566, Mobile
# T1660, CAPEC-98).  Stage 3c uses the same ranking (issue #377).
_DOMAIN_RANK = {"enterprise-attack": 0, "ics-attack": 1, "mobile-attack": 2, "capec": 3}


@functools.lru_cache(maxsize=1)
def _load_techniques() -> tuple[dict[str, str], dict[str, str]]:
    """Return (technique-name->id, id->canonical-name) from mitre_index.json.

    A name shared by several domains resolves to the highest-ranked one
    (_DOMAIN_RANK), not to the first one in the file: the index lists CAPEC first."""
    name2id: dict[str, str] = {}
    name_rank: dict[str, int] = {}
    id2name: dict[str, str] = {}
    path = attack_data.resolve(_MITRE_INDEX)
    try:
        index = json.loads(path.read_text(encoding="utf-8"))
        # A valid JSON that is not an object has no .get(): read it as unreadable.
        if not isinstance(index, dict):
            raise ValueError(f"root is {type(index).__name__}, not an object")
    except (OSError, ValueError) as exc:
        logger.error(f"[aliases] {path.name} unreadable, no technique name is resolved: "
                     f"{type(exc).__name__}: {exc}")
        return name2id, id2name
    for t in index.get("techniques", []):
        tid = (t.get("id") or "").strip()
        name = (t.get("name") or "").lower().strip()
        if tid and name:
            rank = _DOMAIN_RANK.get(t.get("domain", ""), len(_DOMAIN_RANK))
            if rank < name_rank.get(name, len(_DOMAIN_RANK) + 1):
                name2id[name] = tid
                name_rank[name] = rank
            id2name.setdefault(tid.upper(), t["name"])
    return name2id, id2name


def technique_id_for(name: str) -> str | None:
    """MITRE ATT&CK / CAPEC id for a technique name, or None if unknown."""
    if not name:
        return None
    name2id, _ = _load_techniques()
    return name2id.get(name.lower().strip())


def technique_name_for(technique_id: str) -> str | None:
    """Canonical technique name for a MITRE id, or None if unknown."""
    if not technique_id:
        return None
    _, id2name = _load_techniques()
    return id2name.get(technique_id.upper().strip())


@functools.lru_cache(maxsize=1)
def _tactic_ids() -> frozenset[str]:
    """The tactic ids (TA####) of mitre_index.json; empty when it is unreadable,
    which _load_techniques already logs."""
    try:
        index = json.loads(attack_data.resolve(_MITRE_INDEX).read_text(encoding="utf-8"))
        if not isinstance(index, dict):
            raise ValueError(f"root is {type(index).__name__}, not an object")
    except (OSError, ValueError):
        return frozenset()
    return frozenset((t.get("id") or "").strip().upper()
                     for t in index.get("tactics", []) if (t.get("id") or "").strip())


def is_attack_id(attack_id: str) -> bool:
    """Does the bundled ATT&CK index hold this technique or tactic id?"""
    aid = (attack_id or "").upper().strip()
    return bool(aid) and (aid in _load_techniques()[1] or aid in _tactic_ids())
