"""The STIX types a report extracts (ADR-0117).

A scope is a set of STIX types chosen per report; `None` means every type and a
run without one is the run of before.  This module holds the types offered, the
presets, the stages a scope makes useless, and `apply_scope`, the one place
where the types left out are removed: after Stage 3r and before the first write,
once the conflicts between types are settled (ADR-0092 included), so that the
types that stay are those of a full run.

Imports of the stages are lazy: the orchestrator reads the constants without
loading Stage 4.
"""
from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from models.schemas import RawEntity

if TYPE_CHECKING:
    from pipeline.stage3_llm import LLMEnrichmentResult

#: What the stage report says for a stage the scope makes useless (not `disabled`).
REASON = "outside the extraction scope"

SCO_TYPES_OFFERED: tuple[str, ...] = (
    "autonomous-system", "domain-name", "email-addr", "file", "ipv4-addr", "ipv6-addr",
    "mac-addr", "url", "windows-registry-key",
)
SDO_TYPES_OFFERED: tuple[str, ...] = (
    "attack-pattern", "campaign", "course-of-action", "identity", "indicator", "intrusion-set",
    "location", "malware", "threat-actor", "tool", "vulnerability",
)
#: Offered only where GLiNER is asked for it and can run: no other stage finds it.
OPTIONAL_TYPE = "infrastructure"
HOST_ARTIFACT_SCO_TYPES = ("mutex", "process")
SELECTABLE_SCO_TYPES = frozenset((*SCO_TYPES_OFFERED, *HOST_ARTIFACT_SCO_TYPES))

_IOCS = frozenset(SCO_TYPES_OFFERED) | {"indicator"}

#: Preset name -> its types; None = every type.
PRESETS: dict[str, frozenset[str] | None] = {
    "everything": None,
    "iocs": _IOCS,
    "technical": _IOCS | {"malware", "tool", "attack-pattern", "vulnerability"},
    "threat-profile": frozenset({"threat-actor", "intrusion-set", "campaign", "identity", "location",
                                 "malware", "tool", "attack-pattern", "vulnerability"}),
}

# Types a scope may hold without any stage after Stage 2 having work to do.
_STAGE_2_ONLY = SELECTABLE_SCO_TYPES | {"indicator", "vulnerability"}
_SKIPPED_WITHOUT_NAMES = frozenset({"2b", "2c", "2d", "2e", "2g", "3", "3d", "3e", "3f", "3doc", "4c"})


def offered_types() -> tuple[str, ...]:
    """The types a report may choose: the 19 every installation extracts, plus
    `infrastructure` when GLINER_ENTITY_TYPES asks GLiNER for it and GLiNER can run."""
    from models.schemas import EntityType
    from pipeline.host_artifacts import enabled
    from pipeline.stage2e_gliner import _GLINER_LABELS, _LABEL_MAP, gliner_available

    base = (*SDO_TYPES_OFFERED, *SCO_TYPES_OFFERED)
    if enabled():
        base = (*base, *HOST_ARTIFACT_SCO_TYPES)
    asked = any(_LABEL_MAP[label] == EntityType.INFRASTRUCTURE for label in _GLINER_LABELS)
    return (*base, OPTIONAL_TYPE) if asked and gliner_available() else base


def parse_types(types: Collection[str] | None) -> frozenset[str] | None:
    """`types` as a frozenset, None staying None.  ValueError for an empty
    collection and for an unknown type. Current availability is the API's check;
    stored scopes can outlive a change of environment."""
    if types is None:
        return None
    chosen = frozenset(types)
    if not chosen:
        raise ValueError("an extraction scope needs at least one type")
    unknown = sorted(chosen - {*SDO_TYPES_OFFERED, *SELECTABLE_SCO_TYPES, OPTIONAL_TYPE})
    if unknown:
        raise ValueError(f"not an extraction type: {', '.join(unknown)}")
    return chosen


def stix_type_of(entity_type: Any, value: str) -> str | None:
    """The STIX type Stage 4 gives an entity (`ENTITY_TO_STIX`), None when it has
    none.  A URL written without a scheme is a `domain-name`, as Stage 4 maps it.
    A threat actor follows ADR-0141: a group the ATT&CK gazetteer knows (G… id)
    is an `intrusion-set`, so a scope names it under that type."""
    from pipeline.baseline_stix import ENTITY_TO_STIX
    from pipeline.stage4_stix_mapping import _schemeless_url_path, actor_stix_type

    et = str(getattr(entity_type, "value", entity_type))
    if et == "threat_actor":
        return actor_stix_type(value)
    stix = ENTITY_TO_STIX.get(et)
    if stix == "url" and _schemeless_url_path(value) is not None:
        return "domain-name"
    return stix


def skipped_stages(types: frozenset[str] | None, *, ttp_select_with_model: bool) -> frozenset[str]:
    """The stages nothing in `types` needs.  Without `attack-pattern`: 3f, and 2c
    when it retrieves candidates for a model to select from.  With only SCOs,
    `indicator` and `vulnerability`: every stage that reads the text for names."""
    if types is None:
        return frozenset()
    if types <= _STAGE_2_ONLY:
        return _SKIPPED_WITHOUT_NAMES
    if "attack-pattern" in types:
        return frozenset()
    return frozenset({"3f", "2c"}) if ttp_select_with_model else frozenset({"3f"})


@dataclass(frozen=True)
class ScopedExtraction:
    """What `apply_scope` returns: the inputs without the types left out, and
    what it removed, per STIX type and in relationships (counts, no values)."""
    entities: list[RawEntity]
    resolved_away: list[RawEntity]
    llm_result: LLMEnrichmentResult
    removed: dict[str, int]
    relationships_removed: int


def _key(value: str | None) -> str:
    return (value or "").strip().lower()


def apply_scope(
    types: frozenset[str],
    entities: list[RawEntity],
    resolved_away: list[RawEntity],
    llm_result: LLMEnrichmentResult,
    *,
    reconciliation: Any = None,
    baseline_index: Any = None,
) -> ScopedExtraction:
    """`entities`, `resolved_away` and `llm_result` without the types outside `types`.

    Pure: nothing passed in is changed.  A name whose ADR-0092 winner is outside
    the scope goes with it, under every type.  What Stage 3r says the analyst's
    baseline holds stays (the scope applies to what the report adds), and so does
    a relationship it matched.  A relationship goes when an end has only types
    that left; an end named by one type that stays and one that left keeps the
    relationship only if the verb ships as written for the staying types alone
    ("X targets Booking.com", a domain and an identity: not rewired to the domain).
    An end nothing names is Stage 4's to resolve.  `removed` counts distinct
    (name, STIX type) pairs removed, a type removed because its winner left under
    its own type."""
    from pipeline.aliases import alias_surface_forms, canonical_name
    from pipeline.baseline_stix import ENTITY_TO_STIX, MATCHED
    from pipeline.named_entities import with_named_entities
    from pipeline.overrides import is_denied, without_denied_listed
    from pipeline.stage4_stix_mapping import verb_ships_as_written

    rec = reconciliation

    def holds(entity_type: str, value: str) -> bool:
        return rec is not None and rec.entity(entity_type, value)[0] == MATCHED

    # a. The types a name loses to another are decided as Stage 4 will decide them.
    kept_llm, _ = without_denied_listed(llm_result)
    in_text = rec.in_text_entities() if rec is not None else []
    named = with_named_entities(kept_llm, entities + in_text,
                                baseline_holds=None if rec is None else holds)
    conflict_gone = {(_key(o.value), o.entity_type) for o in named.outranked
                     if not any(ENTITY_TO_STIX.get(t) in types for t in o.kept_types)}
    # A type that loses to one that stays names nothing: Stage 4 never builds it, so
    # leaving it out must not take the winner's relationships with it.
    outranked = {(_key(o.value), o.entity_type) for o in named.outranked} - conflict_gone

    # Each reading of the run: (name keys, alias keys, STIX type, stays, names an object).
    items: list[tuple[tuple[str, ...], frozenset[str], str, bool, bool]] = []

    def judge(entity_type: str, value: str, stix: str | None, *extra: str | None) -> bool:
        """Whether this row stays; None as STIX type is not the scope's business."""
        if stix is None:
            return True
        ok = (holds(entity_type, value)
              or (stix in types and (_key(value), entity_type) not in conflict_gone))
        keys = tuple(k for k in dict.fromkeys(_key(v) for v in (value, *extra)) if k)
        aliases: frozenset[str] = frozenset()
        if stix in ("threat-actor", "intrusion-set", "malware", "tool"):
            aliases = frozenset({canonical_name(value, stix).strip().lower(),
                                 *alias_surface_forms(value, stix)})
        if keys:
            items.append((keys, aliases, stix, ok, (keys[0], entity_type) not in outranked))
        return ok

    kept_entities = []
    for e in entities:
        stix = stix_type_of(e.entity_type, e.value)
        if judge(e.entity_type.value, e.value, stix, e.mitre_id if stix == "attack-pattern" else None):
            kept_entities.append(e)
    llm = llm_result
    actors = [n for n in llm.threat_actors
              if judge("threat_actor", n, stix_type_of("threat_actor", n))]
    malware = [n for n in llm.malware_families if judge("malware", n, "malware")]
    tools = [n for n in llm.tools if judge("tool", n, "tool")]
    campaign = (llm.campaign_name
                if llm.campaign_name and judge("campaign", llm.campaign_name, "campaign") else None)
    # #977 — the campaigns list follows the same rule as the legacy slot (scope
    # and active deny rows alike), so an out-of-scope campaign ships nothing.
    campaigns = [c for c in llm.campaigns
                 if c.name and not is_denied(c.name, "campaign")
                 and judge("campaign", c.name, "campaign")]
    ttps = [t for t in llm.ttps if judge("ttp", t.technique_name, "attack-pattern", t.mitre_id)]
    ttp_review = [t for t in llm.ttp_review
                  if judge("ttp", t.name or t.attack_id, "attack-pattern", t.attack_id)]
    sectors = [s for s in llm.targeted_sectors if judge("identity", s, "identity")]
    countries = [c for c in llm.targeted_countries if judge("location", c, "location")]
    mitigations = [c for c in llm.course_of_action if judge("course-of-action", c, "course-of-action")]

    # The readings of a name: what stays and what left, by STIX type; a name no
    # direct reading names falls back to the alias forms, as Stage 4's _NameIndex.
    kept_pairs = {(k, s) for keys, _, s, ok, _ in items if ok for k in keys}
    kept_alias = {(k, s) for _, aliases, s, ok, _ in items if ok for k in aliases}
    staying: dict[str, set[str]] = {}
    gone: dict[str, set[str]] = {}
    alias_staying: dict[str, set[str]] = {}
    alias_gone: dict[str, set[str]] = {}
    removed_pairs: set[tuple[str, str]] = set()
    for keys, aliases, stix, ok, reads in items:
        if not ok and (keys[0], stix) not in kept_pairs:
            removed_pairs.add((keys[0], stix))
        if not reads:
            continue
        for k in keys:
            if ok:
                staying.setdefault(k, set()).add(stix)
            elif (k, stix) not in kept_pairs:
                gone.setdefault(k, set()).add(stix)
        for k in aliases:
            if ok:
                alias_staying.setdefault(k, set()).add(stix)
            elif (k, stix) not in kept_alias:
                alias_gone.setdefault(k, set()).add(stix)
    removed: dict[str, int] = {}
    for _, stix in removed_pairs:
        removed[stix] = removed.get(stix, 0) + 1

    # Resolved away by Stage 2: kept when its own type is in scope and its name still stays.
    staying_keys = set(staying)
    kept_resolved = [e for e in resolved_away
                     if stix_type_of(e.entity_type, e.value) in types and _key(e.value) in staying_keys]

    # The baseline's own objects are readings that stay, whatever the scope says.
    if baseline_index is not None:
        for entry in baseline_index.entries:
            for form in (entry.value, *entry.surface_forms):
                if _key(form):
                    staying.setdefault(_key(form), set()).add(entry.stix_type)

    def readings(name: str) -> tuple[set[str], set[str]]:
        key = _key(name)
        stay, left = staying.get(key, set()), gone.get(key, set())
        if not stay and not left:
            stay, left = alias_staying.get(key, set()), alias_gone.get(key, set())
        return stay, left

    def relationship_stays(rel: Any) -> bool:
        if rec is not None and rec.relation(rel.source_value, rel.relationship_type,
                                            rel.target_value)[0] == MATCHED:
            return True
        (s_stay, s_left), (t_stay, t_left) = readings(rel.source_value), readings(rel.target_value)
        if (s_left and not s_stay) or (t_left and not t_stay):
            return False
        if not (s_stay or s_left) or not (t_stay or t_left):
            return True                      # an end nothing names: Stage 4 decides
        if not ((s_stay and s_left) or (t_stay and t_left)):
            return True
        shipping = [(a in s_stay and b in t_stay)
                    for a in s_stay | s_left for b in t_stay | t_left
                    if verb_ships_as_written(a, rel.relationship_type, b)]
        return bool(shipping) and all(shipping)

    relationships = [r for r in llm.relationships if relationship_stays(r)]
    rel_review = [r for r in llm.rel_review if relationship_stays(r)]
    associations = [a for a in llm.ioc_associations
                    if readings(a.ioc_value)[0] and readings(a.malware_name or "")[0]]

    scoped = llm.model_copy(update={
        "threat_actors": actors, "malware_families": malware, "tools": tools,
        "campaigns": campaigns, "campaign_name": campaign, "ttps": ttps, "ttp_review": ttp_review,
        "targeted_sectors": sectors, "targeted_countries": countries,
        "course_of_action": mitigations, "relationships": relationships,
        "rel_review": rel_review, "ioc_associations": associations,
    })
    gone_relationships = (len(llm.relationships) - len(relationships)
                          + len(llm.rel_review) - len(rel_review))
    return ScopedExtraction(kept_entities, kept_resolved, scoped, removed, gone_relationships)

