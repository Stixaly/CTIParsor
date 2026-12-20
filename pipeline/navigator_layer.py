"""Project a served STIX bundle onto one ATT&CK Navigator matrix."""

import re
from collections import defaultdict
from collections.abc import Iterator, Set

from pipeline.bundle_export import PROP_REVIEW_STATUS

DOMAIN_CHAINS = {
    "enterprise-attack": "mitre-attack",
    "mobile-attack": "mitre-mobile-attack",
    "ics-attack": "mitre-ics-attack",
}
# MITRE's own bundles name each matrix's source after its kill chain: the
# Enterprise bundle writes "mitre-attack", the Mobile and ICS ones
# "mitre-mobile-attack" / "mitre-ics-attack" (#1212). A baseline object ships
# as received (ADR-0090), so all of them are valid ATT&CK sources here.
ATTACK_SOURCES = frozenset(DOMAIN_CHAINS.values())
# The Navigator release the layers were imported into (ghcr.io/mitre-attack/attack-navigator:v5.3.2):
# Enterprise, Mobile and ICS layers open with their techniques and colours.
NAVIGATOR_VERSION = "5.3.2"
MAX_COMMENT_CHARS = 500
# An entry lists at most MAX_STIX_IDS of the attack-patterns it merges, then a count of
# the others. Only ids of the STIX form `attack-pattern--<uuid>` (52 characters) are
# listed; any other id is only counted. Listing every id in every tactic's entry let a
# 17.8 MB hostile bundle make a 118.5 MB layer, and ten 256-character ids per entry still
# allowed ~130 MB with the whole Enterprise index (security reviews of #703). Ten is a
# display choice for Navigator's metadata panel, not a result threshold: the score and
# colour still use every merged attack-pattern.
MAX_STIX_IDS = 10
_STIX_ID = re.compile(r"attack-pattern--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TECHNIQUE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_REVIEW = {
    "human": ("Analyst reviewed", "#3A9D5D"),
    "automatic": ("Automatically reviewed", "#5289C7"),
    "unreviewed": ("Unreviewed", "#F2C14E"),
}
_REVIEW_PRIORITY = {"human": 2, "automatic": 1, "unreviewed": 0}


def _stix_id_metadata(ids: set[str]) -> list[dict]:
    """The STIX ids an entry shows: the first MAX_STIX_IDS well-formed ids in order, then
    how many others it merges (the rest and every malformed id)."""
    shown = sorted(i for i in ids if _STIX_ID.fullmatch(i))[:MAX_STIX_IDS]
    items = [{"name": "STIX ID", "value": i} for i in shown]
    if len(ids) > len(shown):
        items.append({"name": "Other STIX IDs", "value": str(len(ids) - len(shown))})
    return items


def _objects(value: object) -> Iterator[dict]:
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def _technique_ids(pattern: dict) -> set[str]:
    ids = set()
    for ref in _objects(pattern.get("external_references")):
        value = ref.get("external_id")
        if ref.get("source_name") in ATTACK_SOURCES and isinstance(value, str) and _TECHNIQUE_ID.fullmatch(value):
            ids.add(value)
    return ids


def _domains(pattern: dict, phases: list[dict]) -> set[str]:
    domains = pattern.get("x_mitre_domains")
    if isinstance(domains, list) and domains:
        return {domain for domain in DOMAIN_CHAINS if domain in domains}
    return {
        domain for domain, chain in DOMAIN_CHAINS.items()
        if any(phase.get("kill_chain_name") == chain for phase in phases)
    }


def _tactics(phases: list[dict], chain: str, valid_tactics: Set[str]) -> tuple[list[str | None], int]:
    tactics: set[str] = set()
    unknown = 0
    for phase in phases:
        if phase.get("kill_chain_name") != chain:
            continue
        tactic = phase.get("phase_name")
        if isinstance(tactic, str) and tactic in valid_tactics:
            tactics.add(tactic)
        else:
            unknown += 1
    return list(tactics) or [None], unknown


def build_layer(
    bundle: dict, domain: str, attack_release: str | None, *,
    name: str, job_id: str, valid_tactics: Set[str], domain_techniques: Set[str],
) -> tuple[dict, dict]:
    """Return the layer and counts of scored entries, skipped patterns and ignored phases."""
    chain = DOMAIN_CHAINS[domain]
    annotations: dict[tuple[str, str | None], tuple[int, str, str]] = {}
    stix_ids: dict[tuple[str, str | None], set[str]] = defaultdict(set)
    skipped = {
        "unknown domain": 0,
        "missing or invalid ATT&CK ID": 0,
        "ambiguous ATT&CK ID": 0,
        "technique not in the ATT&CK index": 0,
    }
    unknown_tactics = 0
    for pattern in _objects(bundle.get("objects")):
        if pattern.get("type") != "attack-pattern":
            continue
        ids = _technique_ids(pattern)
        if len(ids) > 1:
            skipped["ambiguous ATT&CK ID"] += 1
            continue
        phases = list(_objects(pattern.get("kill_chain_phases")))
        domains = _domains(pattern, phases)
        if not domains:
            skipped["unknown domain"] += 1
            continue
        if not ids:
            skipped["missing or invalid ATT&CK ID"] += 1
            continue
        if domain not in domains:
            continue

        technique = next(iter(ids))
        # Navigator cannot display IDs outside its matrix. The index bounds the number of entries.
        if technique not in domain_techniques:
            skipped["technique not in the ATT&CK index"] += 1
            continue
        review = pattern.get(PROP_REVIEW_STATUS)
        if not isinstance(review, str) or review not in _REVIEW:
            review = "unreviewed"
        citation = pattern.get("description")
        comment = citation[:MAX_COMMENT_CHARS] if isinstance(citation, str) else ""
        # Compare comments at equal review strength to break ties independently of object order.
        annotation = (_REVIEW_PRIORITY[review], comment, review)
        stix_id = pattern.get("id")
        tactics, unknown = _tactics(phases, chain, valid_tactics)
        unknown_tactics += unknown
        for tactic in tactics:
            key = (technique, tactic)
            annotations[key] = max(annotations.get(key, annotation), annotation)
            if isinstance(stix_id, str) and stix_id:
                stix_ids[key].add(stix_id)

    entries: dict[tuple[str, str | None], dict] = {}
    parents: set[tuple[str, str | None]] = set()
    for (technique, tactic), (_, comment, review) in annotations.items():
        entry = {
            "techniqueID": technique,
            "score": 1,
            "color": _REVIEW[review][1],
            "comment": comment,
            "enabled": True,
            "metadata": [
                {"name": "Review status", "value": review},
                *_stix_id_metadata(stix_ids[(technique, tactic)]),
                {"name": "Job ID", "value": job_id},
            ],
        }
        if tactic is not None:
            entry["tactic"] = tactic
        parent, separator, _ = technique.partition(".")
        if separator:
            parents.add((parent, tactic))
            if parent not in domain_techniques:
                entry["showSubtechniques"] = True
        entries[(technique, tactic)] = entry

    scored_count = len(entries)
    for parent, tactic in parents:
        # A parent without a tactic already applies in every tactic. An
        # unscored tactic-specific entry would overwrite its annotations.
        key = (parent, tactic)
        parent_entry = entries.get(key)
        if parent_entry is None and (parent, None) in annotations:
            parent_entry = entries[(parent, None)]
        if parent_entry is not None:
            parent_entry["showSubtechniques"] = True
        elif parent in domain_techniques:
            parent_entry = {"techniqueID": parent, "showSubtechniques": True}
            if tactic is not None:
                parent_entry["tactic"] = tactic
            entries[key] = parent_entry
    for (technique, _), entry in entries.items():
        if (technique, None) in parents:
            entry["showSubtechniques"] = True

    versions = {"layer": "4.5", "navigator": NAVIGATOR_VERSION}
    if attack_release:
        versions["attack"] = attack_release.split(".", 1)[0]
    skipped_count = sum(skipped.values())
    reasons = ", ".join(f"{reason}: {count}" for reason, count in skipped.items() if count)
    description = (f"Job {job_id}. ATT&CK release: {attack_release or 'unknown'}. "
                   f"Skipped attack-patterns: {skipped_count}.")
    if reasons:
        description += f" Reasons: {reasons}."
    if unknown_tactics:
        description += f" Ignored phases (unknown tactic: {unknown_tactics})."
    layer = {
        "name": f"{name} — {domain}",
        "versions": versions,
        "domain": domain,
        "description": description,
        # Navigator loads entries in order: apply all-tactic defaults first.
        "techniques": [
            entries[key] for key in sorted(entries, key=lambda key: (key[1] is not None, key[0], key[1] or ""))
        ],
        "gradient": {"colors": ["#FFFFFF", "#808080"], "minValue": 0, "maxValue": 1},
        "legendItems": [{"label": label, "color": color} for label, color in _REVIEW.values()],
        "layout": {"layout": "side", "showID": False, "showName": True},
        "hideDisabled": False,
        "sorting": 0,
        "filters": {},
    }
    return layer, {"techniques": scored_count, "skipped": skipped_count, "unknown_tactics": unknown_tactics}
