"""
STIX 2.1 suggested-relationship constraints.

Source of truth: the per-SDO "Relationships" summary tables and the Common
Relationships section (§3.7) of the OASIS *STIX Version 2.1* specification.

Why this exists
---------------
STIX 2.1 explicitly PERMITS relationships that are not in these tables
("Relationships are not restricted to those listed below"), and the default
stix2validator run therefore reports a non-listed edge as *valid*.  But the
spec's **strict / best-practice** check ({202}) flags any (source, verb, target)
triple that is not a *suggested* relationship for that object-type pair.

`rel_is_suggested()` lets the STIX mapper keep every emitted relationship within
the suggested model: a verb that is not suggested for a pair is downgraded to
the universal ``related-to`` (always valid between any two objects per §3.7)
instead of being emitted as a non-conformant edge.

The table below is transcribed verbatim from stix-v2.1-os; ``"*SCO*"`` is the
spec's "<All STIX Cyber-observable Objects>" wildcard.
"""
from __future__ import annotations

# All STIX 2.1 SCO (cyber-observable) types — §6.
SCO_TYPES: frozenset[str] = frozenset({
    "artifact", "autonomous-system", "directory", "domain-name", "email-addr",
    "email-message", "file", "ipv4-addr", "ipv6-addr", "mac-addr", "mutex",
    "network-traffic", "process", "software", "url", "user-account",
    "windows-registry-key", "x509-certificate",
})

# All STIX 2.1 SDO types — §4.  A relationship links SDOs and SCOs, never an
# SRO or a meta object such as a marking-definition (§5.1).
SDO_TYPES: frozenset[str] = frozenset({
    "attack-pattern", "campaign", "course-of-action", "grouping", "identity",
    "incident", "indicator", "infrastructure", "intrusion-set", "location",
    "malware", "malware-analysis", "note", "observed-data", "opinion", "report",
    "threat-actor", "tool", "vulnerability",
})

# Common relationships (§3.7) usable between ANY two objects.
_UNIVERSAL_ANY: frozenset[str] = frozenset({"related-to"})
# Common relationships valid only when source and target share the same type.
_UNIVERSAL_SAME_TYPE: frozenset[str] = frozenset({"duplicate-of", "derived-from"})

# Forward relationship summaries, keyed by source type → verb → {target types}.
_SUGGESTED: dict[str, dict[str, frozenset[str]]] = {
    "attack-pattern": {
        "delivers": frozenset({"malware"}),
        "targets": frozenset({"identity", "location", "vulnerability"}),
        "uses": frozenset({"malware", "tool"}),
    },
    "campaign": {
        "attributed-to": frozenset({"intrusion-set", "threat-actor"}),
        "compromises": frozenset({"infrastructure"}),
        "originates-from": frozenset({"location"}),
        "targets": frozenset({"identity", "location", "vulnerability"}),
        "uses": frozenset({"attack-pattern", "infrastructure", "malware", "tool"}),
    },
    "course-of-action": {
        "investigates": frozenset({"indicator"}),
        "mitigates": frozenset({"attack-pattern", "indicator", "malware", "tool", "vulnerability"}),
        "remediates": frozenset({"malware", "vulnerability"}),
    },
    "domain-name": {
        "resolves-to": frozenset({"domain-name", "ipv4-addr", "ipv6-addr"}),
    },
    "identity": {
        "located-at": frozenset({"location"}),
    },
    "indicator": {
        "based-on": frozenset({"observed-data"}),
        "indicates": frozenset({"attack-pattern", "campaign", "infrastructure",
                                "intrusion-set", "malware", "threat-actor", "tool"}),
    },
    "infrastructure": {
        "communicates-with": frozenset({"domain-name", "infrastructure", "ipv4-addr", "ipv6-addr", "url"}),
        "consists-of": frozenset({"*SCO*", "infrastructure", "observed-data"}),
        "controls": frozenset({"infrastructure", "malware"}),
        "delivers": frozenset({"malware"}),
        "has": frozenset({"vulnerability"}),
        "hosts": frozenset({"malware", "tool"}),
        "located-at": frozenset({"location"}),
        "uses": frozenset({"infrastructure"}),
    },
    "intrusion-set": {
        "attributed-to": frozenset({"threat-actor"}),
        "compromises": frozenset({"infrastructure"}),
        "hosts": frozenset({"infrastructure"}),
        "originates-from": frozenset({"location"}),
        "owns": frozenset({"infrastructure"}),
        "targets": frozenset({"identity", "location", "vulnerability"}),
        "uses": frozenset({"attack-pattern", "infrastructure", "malware", "tool"}),
    },
    "ipv4-addr": {
        "belongs-to": frozenset({"autonomous-system"}),
        "resolves-to": frozenset({"mac-addr"}),
    },
    "ipv6-addr": {
        "belongs-to": frozenset({"autonomous-system"}),
        "resolves-to": frozenset({"mac-addr"}),
    },
    "malware": {
        "authored-by": frozenset({"intrusion-set", "threat-actor"}),
        "beacons-to": frozenset({"infrastructure"}),
        "communicates-with": frozenset({"domain-name", "ipv4-addr", "ipv6-addr", "url"}),
        "controls": frozenset({"malware"}),
        "downloads": frozenset({"file", "malware", "tool"}),
        "drops": frozenset({"file", "malware", "tool"}),
        "exfiltrates-to": frozenset({"infrastructure"}),
        "exploits": frozenset({"vulnerability"}),
        "originates-from": frozenset({"location"}),
        "targets": frozenset({"identity", "infrastructure", "location", "vulnerability"}),
        "uses": frozenset({"attack-pattern", "infrastructure", "malware", "tool"}),
        "variant-of": frozenset({"malware"}),
    },
    "malware-analysis": {
        "characterizes": frozenset({"malware"}),
        "analysis-of": frozenset({"malware"}),
        "static-analysis-of": frozenset({"malware"}),
        "dynamic-analysis-of": frozenset({"malware"}),
    },
    "threat-actor": {
        "attributed-to": frozenset({"identity"}),
        "compromises": frozenset({"infrastructure"}),
        "hosts": frozenset({"infrastructure"}),
        "impersonates": frozenset({"identity"}),
        "located-at": frozenset({"location"}),
        "owns": frozenset({"infrastructure"}),
        "targets": frozenset({"identity", "location", "vulnerability"}),
        "uses": frozenset({"attack-pattern", "infrastructure", "malware", "tool"}),
    },
    "tool": {
        "delivers": frozenset({"malware"}),
        "drops": frozenset({"malware"}),
        "has": frozenset({"vulnerability"}),
        "targets": frozenset({"identity", "infrastructure", "location", "vulnerability"}),
        "uses": frozenset({"infrastructure"}),
    },
}


# Pairs this project emits on purpose although the spec does not list them
# (ADR-0061).  Kept apart from _SUGGESTED so that table stays a verbatim
# transcription: ``indicator --based-on--> <SCO>`` links an Indicator straight
# to the observable it was built from, instead of through an ObservedData whose
# first/last_observed times would be the build time, not an observation.  The
# default stix2validator run accepts it; only the strict best-practice check
# ({202}) reports it.
_PROJECT_EXTENSIONS: dict[str, dict[str, frozenset[str]]] = {
    "indicator": {"based-on": frozenset({"*SCO*"})},
}


# ── Issue #964 — candidate-pair filtering ─────────────────────────────────────
#
# The two-pass relation extraction (#964) only asks the LLM about pairs of
# entities for which STIX 2.1 permits at least one *specific* verb, so the
# closed per-pair question always has a real choice to offer.  The map below
# translates the project's EntityType values (models.schemas) into the STIX
# 2.1 type names the tables above are keyed on; it is kept here, next to those
# tables, so the candidate filter and the mapper read the same knowledge.

# EntityType value -> STIX 2.1 object type.  Hashes are `file` SCOs (the hash
# is the file's name/content digest), command lines are `process` SCOs.
ENTITY_TYPE_TO_STIX: dict[str, str] = {
    "ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name",
    "url": "url", "email": "email-addr", "md5": "file", "sha1": "file",
    "sha256": "file", "sha512": "file", "mac_addr": "mac-addr",
    "asn": "autonomous-system", "file": "file",
    "registry_key": "windows-registry-key", "mutex": "mutex",
    "command_line": "process", "network_traffic": "network-traffic",
    "user_account": "user-account",
    "cve": "vulnerability",
    "ttp": "attack-pattern", "technique": "attack-pattern",
    "tactic": "attack-pattern", "procedure": "attack-pattern",
    "malware": "malware", "threat_actor": "threat-actor",
    "intrusion_set": "intrusion-set", "tool": "tool", "campaign": "campaign",
    "infrastructure": "infrastructure", "identity": "identity",
    "location": "location", "incident": "incident",
}


def stix_type_for_entity_type(entity_type: str) -> str | None:
    """The STIX 2.1 object type an EntityType value maps to, or None when the
    type has no STIX counterpart (the pair filter then drops the pair — an
    unknown type is given no benefit of the doubt here, the opposite of
    `rel_is_suggested`, which only downgrades verbs it can positively prove
    non-suggested)."""
    if not entity_type:
        return None
    return ENTITY_TYPE_TO_STIX.get(entity_type.strip().lower())


def allowed_verbs_between(src_type: str, tgt_type: str) -> frozenset[str]:
    """Every verb STIX 2.1 permits for ``src_type --verb--> tgt_type``: the
    pair-specific verbs of the per-object tables plus the project extensions
    (ADR-0061), and the §3.7 common relationships valid for the pair
    (``related-to`` between any two objects; ``duplicate-of`` / ``derived-from``
    only between two of the same type).

    This is the closed list the #964 per-pair question enumerates (plus
    "aucun"): the same knowledge the STIX mapper uses, given to the decoder
    instead of repaired after the fact (#955).
    """
    verbs: set[str] = set(_UNIVERSAL_ANY)
    if src_type and src_type == tgt_type:
        verbs |= _UNIVERSAL_SAME_TYPE
    for table in (_SUGGESTED, _PROJECT_EXTENSIONS):
        for verb, targets in table.get(src_type, {}).items():
            if tgt_type in targets or ("*SCO*" in targets and tgt_type in SCO_TYPES):
                verbs.add(verb)
    return frozenset(verbs)


def specific_verbs_between(src_type: str, tgt_type: str) -> frozenset[str]:
    """`allowed_verbs_between` minus the §3.7 common relationships — the
    informative part.  A candidate pair (#964, step B) is kept only when this
    is non-empty in at least one direction: `related-to` alone says nothing
    about the pair and would only invite the model to answer it."""
    return allowed_verbs_between(src_type, tgt_type) - _UNIVERSAL_ANY - _UNIVERSAL_SAME_TYPE


def rel_is_allowed(src_type: str, verb: str, tgt_type: str) -> bool:
    """`rel_is_suggested`, plus the project's documented extensions (ADR-0061).

    The STIX mapper uses this to decide whether to keep a verb or downgrade it
    to ``related-to``; `rel_is_suggested` stays the pure spec check.
    """
    if rel_is_suggested(src_type, verb, tgt_type):
        return True
    targets = _PROJECT_EXTENSIONS.get(src_type, {}).get((verb or "").lower())
    if targets is None:
        return False
    return tgt_type in targets or ("*SCO*" in targets and tgt_type in SCO_TYPES)


#: Verbs with a suggested stand-in for the same pair (#977): a `beacons-to` /
#: `exfiltrates-to` towards a bare observable is not a suggested pair, but
#: `communicates-with` is (`malware → domain/ip/url`), so the edge keeps a typed
#: verb on the observable instead of degrading to `related-to`.
_VERB_FALLBACK_OBSERVABLE_TARGET: frozenset[str] = frozenset({"beacons-to", "exfiltrates-to"})


def fallback_verb(src_type: str, verb: str, tgt_type: str) -> str | None:
    """A suggested verb that says the same thing for this pair, when `verb` itself
    is not suggested: `beacons-to`/`exfiltrates-to` towards an SCO becomes
    `communicates-with`, but only where the spec lists that verb for the source
    (there is no `intrusion-set communicates-with <SCO>`).  None when there is no
    such fallback — the caller then degrades to `related-to`."""
    verb = (verb or "").strip().lower()
    if verb in _VERB_FALLBACK_OBSERVABLE_TARGET and tgt_type in SCO_TYPES:
        if rel_is_suggested(src_type, "communicates-with", tgt_type):
            return "communicates-with"
    return None


def rel_is_listed(src_type: str, verb: str, tgt_type: str) -> bool:
    """True when `verb` is named for this exact pair: by the spec's per-object
    relationship tables, or by a project extension (ADR-0061).

    Stricter than `rel_is_allowed` on purpose.  The §3.7 common relationships
    (``related-to``, ``duplicate-of``, ``derived-from``) are valid between any
    two objects, so they say nothing about the pair; an unknown or empty type
    is not given the benefit of the doubt.  Stage 4 keeps an observable as the
    direct endpoint opposite an SDO only for such a verb, and routes every other
    claim through the observable's Indicator (ADR-0062).
    """
    if not src_type or not verb or not tgt_type:
        return False
    verb = verb.lower()
    for table in (_SUGGESTED, _PROJECT_EXTENSIONS):
        targets = table.get(src_type, {}).get(verb)
        if targets and (tgt_type in targets or ("*SCO*" in targets and tgt_type in SCO_TYPES)):
            return True
    return False


def all_relationship_verbs() -> frozenset[str]:
    """Every verb the tables above accept: the per-object suggested
    relationships, the §3.7 common ones and the project extensions.

    This is the closed list the LLM's JSON schema puts on
    `relationship_type` (issue #955): the same knowledge the STIX mapper
    uses, given to the decoder instead of repaired after the fact.
    """
    verbs = set(_UNIVERSAL_ANY) | set(_UNIVERSAL_SAME_TYPE)
    for table in (_SUGGESTED, _PROJECT_EXTENSIONS):
        for verbs_by_target in table.values():
            verbs.update(verbs_by_target)
    return frozenset(verbs)


def rel_is_suggested(src_type: str, verb: str, tgt_type: str) -> bool:
    """
    Return True if (src_type) --verb--> (tgt_type) is a *suggested* STIX 2.1
    relationship (i.e. would not raise a {202} best-practice warning).

    Returns True when any type is unknown/empty — we only downgrade verbs we can
    positively prove are non-suggested, never edges we simply can't classify.
    """
    if not src_type or not verb or not tgt_type:
        return True
    verb = verb.lower()

    # §3.7 common relationships
    if verb in _UNIVERSAL_ANY:
        return True
    if verb in _UNIVERSAL_SAME_TYPE:
        return src_type == tgt_type

    targets = _SUGGESTED.get(src_type, {}).get(verb)
    if targets is None:
        return False
    if tgt_type in targets:
        return True
    if "*SCO*" in targets and tgt_type in SCO_TYPES:
        return True
    return False
