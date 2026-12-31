"""Stage 3i: every IoC association carries the words that link it (#1144, ADR-0151).

The model links observables to threats without a quote (`ioc_associations`).  This stage reads the
report's own layout (`pipeline.ioc_layout`), with no model call, and:

- records on each association the sentence, the row or the title that links its two names;
- adds the association a row or a title gives and the model left out;
- holds for review (ADR-0082) the association nothing in the report links.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from models.schemas import AssertionPolarity, EntityType, RawEntity
from pipeline.benign import benign_reason
from pipeline.evidence_span import locate
from pipeline.ioc_layout import NO_THREAT, NOT_FOUND, SENTENCE, IocLayout, Support
from pipeline.ioc_role import _norm_with_map, cased_tail
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipReview

#: `relationships.held_reason` of an association no sentence, row or title links.
UNSUPPORTED = "no sentence, table row or title links this value to the threat"

#: The named entities a row or a title may give an observable, with their STIX type.
_THREAT_STIX: dict[EntityType, str] = {
    EntityType.MALWARE: "malware",
    EntityType.THREAT_ACTOR: "threat-actor",
    EntityType.CAMPAIGN: "campaign",
}
_OBSERVABLES = frozenset({
    EntityType.IPV4, EntityType.IPV6, EntityType.DOMAIN, EntityType.URL, EntityType.EMAIL,
    EntityType.MD5, EntityType.SHA1, EntityType.SHA256, EntityType.SHA512, EntityType.FILE,
    EntityType.MAC_ADDR, EntityType.ASN, EntityType.REGISTRY_KEY, EntityType.MUTEX, EntityType.COMMAND_LINE,
    EntityType.NETWORK_TRAFFIC, EntityType.USER_ACCOUNT,
})
#: How many abstentions the stage report lists; the counts cover them all.
MAX_ABSTENTIONS = 200


@dataclass
class Attribution:
    """What Stage 3i makes of the associations of one report."""
    associations: list[IoCAssociation] = field(default_factory=list)
    held: list[RelationshipReview] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    abstentions: list[dict[str, Any]] = field(default_factory=list)


def threat_spellings(named: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """The threats of `(name, STIX type)` pairs, each with the spellings the report may use.

    Two names of one threat (`OilRig`, `APT34`) of the same STIX type are one entry, under
    the first of them: a row that holds both names one threat, not two.  Two threats of
    different STIX types that share a surface form (`Uroburos` malware S0022 and `Turla`
    threat-actor G0010, both `snake`) stay separate entries; if two types also share the
    exact same key name (`Snake`), only spellings shared by both remain so type-specific
    aliases never leak across types (#1866)."""
    from pipeline.aliases import alias_surface_forms

    known: dict[tuple[str, str], str] = {}
    by_type: dict[tuple[str, str], set[str]] = {}
    for name, stix_type in named:
        if not name or not name.strip():
            continue
        kind = (stix_type or "").strip().lower()
        forms = {name.casefold(), *(s.casefold() for s in alias_surface_forms(name, kind))}
        first = next((known[(f, kind)] for f in sorted(forms) if (f, kind) in known), name)
        for form in forms:
            known.setdefault((form, kind), first)
        by_type.setdefault((first, kind), set()).update(forms)

    grouped: dict[str, list[set[str]]] = {}
    for (first, _), forms in by_type.items():
        grouped.setdefault(first, []).append(forms)

    out: dict[str, list[str]] = {}
    for first, form_sets in grouped.items():
        folded = first.casefold()
        kept = form_sets[0] if len(form_sets) == 1 else set.intersection(*form_sets)
        out[first] = sorted(f for f in kept if f != folded)
    return out


def _named_threats(entities: Sequence[RawEntity], llm: LLMEnrichmentResult) -> list[tuple[str, str]]:
    names = [(n, "malware") for n in llm.malware_families]
    names += [(n, "threat-actor") for n in llm.threat_actors]
    names += [(c.name, "campaign") for c in llm.campaigns]
    if llm.campaign_name:
        names.append((llm.campaign_name, "campaign"))
    names += [(e.value, _THREAT_STIX[e.entity_type]) for e in entities if e.entity_type in _THREAT_STIX]
    return names


#: A value as the report and the model may both write it: "evil[.]com" and "evil.com" are one, the paths /A and /a two.
_ValueKey = tuple[str, str]
_BRACKETS = re.compile(r"[\[\](){}]")


def _value_key(value: str) -> _ValueKey:
    bare = _BRACKETS.sub("", value.strip())
    return _norm_with_map(bare)[0], cased_tail(bare)


def _quoted(llm: LLMEnrichmentResult, text: str) -> tuple[dict[tuple[_ValueKey, str], str], set[tuple[_ValueKey, str]]]:
    """What the model's `indicates` relationships say of each pair: the sentence it quotes, when the report holds
    it, and the pairs the report denies."""
    quotes: dict[tuple[_ValueKey, str], str] = {}
    denied: set[tuple[_ValueKey, str]] = set()
    for r in llm.relationships:
        if r.relationship_type != "indicates":
            continue
        key = (_value_key(r.source_value), r.target_value.strip().casefold())
        if r.assertion is not None and r.assertion.polarity == AssertionPolarity.DENIED:
            denied.add(key)
        elif r.evidence_text and locate(r.evidence_text, text) is not None:
            quotes[key] = r.evidence_text
    return quotes, denied


def attribute(text: str, entities: Sequence[RawEntity], llm: LLMEnrichmentResult) -> Attribution:
    """The associations of `llm` with their evidence, the ones the layout adds, and the ones to hold.

    An association Stage 4 cannot build anyway (its value is not an observable of the report, or is on
    the list of legitimate values) stays as it is: Stage 4 records why it does not ship."""
    values = {_value_key(e.value): e.value for e in entities if e.entity_type in _OBSERVABLES}
    by_text: dict[str, list[_ValueKey]] = {}
    for known in values:
        by_text.setdefault(known[0], []).append(known)
    benign = {_value_key(e.value) for e in entities
              if e.entity_type in _OBSERVABLES and benign_reason(e.entity_type, e.value)}
    threats = threat_spellings(_named_threats(entities, llm))
    # The model may link an observable to a tool: its own names are searched too, for `support` only.
    linked: Mapping[str, Iterable[str]] = threat_spellings(
        (a.malware_name, "malware") for a in llm.ioc_associations if a.malware_name)
    cited = IocLayout(text, values.values(), linked)
    layout = IocLayout(text, values.values(), threats)
    owner = {s.casefold(): name for name, spellings in linked.items() for s in (name, *spellings)}
    quoted, denied = _quoted(llm, text)
    already_held = {(_value_key(r.source_value), r.target_value.strip().casefold()) for r in llm.rel_review}

    out = Attribution()
    tally: Counter[str] = Counter()
    seen: set[tuple[_ValueKey, str]] = set()
    for assoc in llm.ioc_associations:
        name = (assoc.malware_name or "").strip()
        if not assoc.ioc_value.strip() or not name:
            continue
        written = _value_key(assoc.ioc_value)
        if written not in values and len(by_text.get(written[0], ())) == 1:     # the case of a path, read otherwise
            written = by_text[written[0]][0]
        value = values.get(written)
        key = (written, name.casefold())
        if key in seen:
            continue
        seen.add(key)
        if value is None or key[0] in benign:
            out.associations.append(assoc)
            continue
        found = None if key in denied else cited.support(value, owner.get(key[1], name))
        if found is not None:
            out.associations.append(_with_evidence(assoc, found, layout))
            tally[found.basis] += 1
        elif key in quoted and key not in denied:
            out.associations.append(assoc.model_copy(update={
                "evidence_basis": SENTENCE, "evidence_text": quoted[key]}))
            tally[SENTENCE] += 1
        else:
            tally["held"] += 1
            if key not in already_held:
                out.held.append(RelationshipReview(
                    source_value=assoc.ioc_value, relationship_type="indicates",
                    target_value=assoc.malware_name, reason=UNSUPPORTED))

    same_threat = {s.casefold(): name for name, spellings in threats.items() for s in (name, *spellings)}
    shipped = {(_value_key(a.ioc_value), same_threat.get((a.malware_name or "").casefold(), a.malware_name))
               for a in out.associations}
    for folded, value in values.items():
        if folded in benign:
            continue
        answer = layout.deduce(value)
        if isinstance(answer, Support) and not any(
                pair == folded and same_threat.get(refused) == answer.threat for pair, refused in denied):
            if (folded, answer.threat) in shipped:
                continue
            out.associations.append(_with_evidence(
                IoCAssociation(ioc_value=value, malware_name=answer.threat), answer, layout))
            tally["added"] += 1
            # The layout gives the link the model gave without evidence: nothing is left to decide.
            given = (folded, answer.threat)
            kept = [h for h in out.held
                    if (_value_key(h.source_value), same_threat.get(h.target_value.casefold())) != given]
            tally["held"] -= len(out.held) - len(kept)
            out.held = kept
            continue
        if isinstance(answer, Support):              # the model read a sentence that denies the link
            tally["abstained_denied"] += 1
            continue
        tally[f"abstained_{answer.reason}"] += 1
        if answer.reason not in (NO_THREAT, NOT_FOUND) and len(out.abstentions) < MAX_ABSTENTIONS:
            out.abstentions.append({
                "value": value, "reason": answer.reason, "threats": list(answer.threats),
                "line": None if answer.start is None else layout.line_number(answer.start)})
    out.counts = {"associations": len(out.associations), **{k: n for k, n in sorted(tally.items()) if n}}
    return out


def _with_evidence(assoc: IoCAssociation, found: Support, layout: IocLayout) -> IoCAssociation:
    return assoc.model_copy(update={"evidence_basis": found.basis, "evidence_text": found.text,
                                    "evidence_line": layout.line_number(found.start)})
