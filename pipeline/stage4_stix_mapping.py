"""Stage 4: map the extracted entities and relationships to a STIX 2.1 bundle.

build_stix_bundle() turns the entities of Stages 2 and 3 into STIX objects: SDOs
for malware, actors, techniques and identities, SCOs and indicators for the
observables, and the relationships between them.  The TLP and PAP markings
(normalise_tlp(), tlp_default()) and the author identity are set on every object.
Each decision is written to the MappingLedger.  verify_ioc_coverage() checks that
each IoC reached the bundle.  Detection rules quoted in a report become indicators
(_add_embedded_rule_indicator()).

The phases of _BundleBuild.run() run in a fixed order, and each reads what the ones before it
left: the SCOs and the roles first, then the SDOs (entities, named actors, TTPs and campaigns,
locations, identities, courses of action), the Indicators, the relationships and their dates,
the baseline and the Report, and last the markings, the properties and the bundle.  Moving a
phase can change the bundle.
"""

import base64
import functools
import json
import os
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import stix2
import yaml
from jsonschema import Draft202012Validator

# Initialize logging
from api.logging_config import get_logger
from models.schemas import (
    PROPERTIES_BY_STIX_TYPE,
    STIX_RELATIONSHIP_TYPES,
    EntityType,
    Mention,
    RawEntity,
    assertion_doubt,
)
from pipeline import attack_data, attack_ids, gazetteer_policy, ioc_role, stix_ids
from pipeline.aliases import (
    alias_surface_forms,
    canonical_name,
    mitre_id_for,
    technique_name_for,
    type_conflict,
)
from pipeline.benign import benign_reason
from pipeline.bundle_ledger import ORIGIN_EXTRACTED, MappingLedger
from pipeline.calibration import cap_confidence
from pipeline.detection.pattern_check import REFUSED as PATTERN_REFUSED
from pipeline.detection.pattern_check import check_pattern, net_rule_dialect
from pipeline.detection.pattern_check import ledger_info as pattern_ledger_info
from pipeline.detection.suricata_atoms import parse_options, rule_body, rule_header
from pipeline.detection.yara_atoms import split_rules
from pipeline.detection.yara_check import DOES_NOT_COMPILE, TOO_LARGE, prepare_embedded_rule
from pipeline.edge_justification import justify
from pipeline.generic_relations import GENERIC_VERB, HELD_REASONS, GenericReview, origin_of
from pipeline.host_artifacts import has_literal_value
from pipeline.ioc_role import MALICIOUS as ROLE_MALICIOUS
from pipeline.ioc_role import OBSERVABLE_IOC_TYPES as _OBSERVABLE_IOC_TYPES
from pipeline.markdown_text import collapse_whitespace, escape_inline
from pipeline.mitre_db import no_tactic_reason, technique_stix_fields
from pipeline.network_traffic import parse_network_traffic
from pipeline.object_aliases import collect_object_aliases
from pipeline.object_mentions import (
    MENTION_CAP,
    MENTION_TYPES,
    MentionIndex,
    entity_mentions,
    export_mentions,
    find_mentions,
    mention_description,
    quote_key,
    technique_description,
)
from pipeline.object_properties import apply_to_object as _apply_object_properties
from pipeline.object_properties import collect_object_properties
from pipeline.regex_safety import PY_WHITESPACE, compile_pattern, glued_to_a_word
from pipeline.report_markdown import opencti_file, report_description
from pipeline.report_source import SourceInfo
from pipeline.report_source import external_reference as source_reference
from pipeline.report_source import reliability_label as source_reliability
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4b_graph_completion import (
    HELD_FOR_REVIEW,
    OPPOSITE_POLARITY,
    REJECTED_BY_ANALYST,
    WEAKER_ASSERTION,
    CompletionStats,
    RefusedRelationship,
    both_directions,
    complete_graph,
    denies,
    stated_by_the_report,
)
from pipeline.stix_access import field as _field
from pipeline.stix_rel_spec import fallback_verb, rel_is_allowed, rel_is_listed
from pipeline.temporal import export_mode, export_plan, merge_times, temporal_identity

logger = get_logger(__name__)

# Match the floor in temporal.py:1275 and :1367 for keyed headers and metadata.
# The whole-line header branch has no year floor.
_EARLIEST_SOURCE_YEAR = 1990


def _anchor_data(anchor) -> dict:
    data = anchor.model_dump(mode="json") if hasattr(anchor, "model_dump") else anchor
    return data if isinstance(data, dict) else {}


def _source_published(data: dict) -> dict | None:
    """The source anchor to carry as `x_source_published`."""
    value = data.get("value")
    if not isinstance(value, str) or not value or data.get("source") == "file_metadata":
        return None
    return {k: data[k] for k in ("value", "source", "detail") if data.get(k)}


def _publication_time(data: dict, build_time: datetime) -> tuple[datetime, str, str | None]:
    """A publication-grade day at midnight UTC, or build time and the reason."""
    if data.get("source") == "file_metadata":
        return build_time, "build_time", None
    value = data.get("value", "")
    if not isinstance(value, str):
        return build_time, "build_time", "invalid_anchor_date"
    if not value:
        return build_time, "build_time", None
    try:
        day = date.fromisoformat(str(value)[:10])
    except ValueError:
        return build_time, "build_time", "invalid_anchor_date"
    if day.year < _EARLIEST_SOURCE_YEAR:
        return build_time, "build_time", "implausible_anchor_date"
    when = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    if when > build_time:
        return build_time, "build_time", "future_anchor_date"
    return when, "report_published", None


def _with_temporal(sro, plan):
    """The same SRO (same id, same properties) carrying a relationship's dates
    (ADR-0063 §7): every assertion in `x_temporal_assertions`, and only the
    native bounds `plan` allows."""
    data = json.loads(sro.serialize())
    for key in ("start_time", "stop_time", "x_temporal_assertions"):
        data.pop(key, None)
    if plan.start_time is not None:
        data["start_time"] = plan.start_time
    if plan.stop_time is not None:
        data["stop_time"] = plan.stop_time
    if plan.assertions:
        data["x_temporal_assertions"] = plan.assertions
    return stix2.Relationship(allow_custom=True, **data)


# ---------------------------------------------------------------------------
# Policy-pin synthesis accounting (ADR-0026)
#
# ADR-0024 capped policy-pin materialisation at `max_pinned_edges`.  Measured
# afterwards, that cap was saturated on 4 of 4 stored bundles and truncated by
# the RANK of the rule in the policy array: on GREYVIBE the 10th rule
# (`malware uses attack-pattern`, 13 x 39 = 507 candidate pairs) consumed the
# whole budget and the 13 rules after it emitted nothing, silently.
#
# These types carry the per-rule accounting out of the pass so the truncation
# is visible instead of being a single log line naming one rule.
# ---------------------------------------------------------------------------
@dataclass
class PinRuleStat:
    """Per-rule accounting for one policy-pin materialisation rule."""
    rule: str          # "<src> <verb> <tgt>", e.g. "malware uses attack-pattern"
    candidates: int    # pairs that survived the evidence gate, before budgeting
    emitted: int       # pairs actually emitted after budget allocation
    truncated: int     # candidates - emitted (cut by the budget)
    # Pairs the ADR-0027 evidence gate refused because the report never links
    # the two objects.  Kept apart from `truncated` on purpose: "the budget ran
    # out" and "the document does not support this" are different verdicts and
    # an analyst reads them differently.
    blocked: int = 0


@dataclass
class PinStats:
    """Outcome of the policy-pin materialisation pass."""
    budget: int = 0
    mode: str = "fair-share"
    rules: list[PinRuleStat] = field(default_factory=list)
    # Pairs a rule would have pinned and did not, an analyst having rejected
    # that triple or holding it for review (ADR-0013, amendment 2026-10-26).
    # For the mapping ledger; not in to_dict(), which ships in the bundle.
    refused: list[dict] = field(default_factory=list)

    @property
    def total_candidates(self) -> int:
        """The candidates of all pin rules, before the budget is applied."""
        return sum(r.candidates for r in self.rules)

    @property
    def total_emitted(self) -> int:
        """The pairs emitted by all pin rules."""
        return sum(r.emitted for r in self.rules)

    @property
    def total_truncated(self) -> int:
        """The candidates cut by the budget, over all pin rules."""
        return sum(r.truncated for r in self.rules)

    @property
    def total_blocked(self) -> int:
        """The pairs the evidence gate refused, over all pin rules."""
        return sum(r.blocked for r in self.rules)

    def to_dict(self) -> dict:
        """Serialise stats, excluding rules that neither matched nor were gated."""
        filtered = [r for r in self.rules if r.candidates > 0 or r.blocked > 0]
        filtered.sort(key=lambda r: (-(r.candidates + r.blocked), r.rule))
        return {
            "budget": self.budget,
            "mode": self.mode,
            "total_candidates": self.total_candidates,
            "total_emitted": self.total_emitted,
            "total_truncated": self.total_truncated,
            "total_blocked": self.total_blocked,
            "rules": [
                {
                    "rule": r.rule,
                    "candidates": r.candidates,
                    "emitted": r.emitted,
                    "truncated": r.truncated,
                    "blocked": r.blocked,
                }
                for r in filtered
            ],
        }


# Provenance & sharing metadata — authoring Identity + TLP/PAP markings
#
# Every object in the bundle is stamped with:
#   • created_by_ref      → an Identity SDO representing CTIParsor as the
#                           intelligence AUTHOR (not the threat actor).  SCOs
#                           are marked but carry no created_by_ref (STIX 2.1
#                           cyber-observables have no such property).
#   • object_marking_refs → TLP (and optionally PAP) markings.
#
# TLP uses the well-known marking-definition objects bundled with stix2 (fixed
# IDs per the spec) for CLEAR, GREEN, AMBER and RED.  The level comes from the
# per-job `tlp_level`, falling back to the STIX_TLP env default — and a level
# that is not one of the known ones is an error, never a quieter marking
# (ADR-0073: a bundle that said TLP:WHITE because `TLP:AMBER` was spelled
# with its prefix is the worst outcome a marking can have).  PAP is not part
# of OASIS STIX 2.1, so it's a "statement" marking that still passes strict
# JSON-schema validation.  Together this makes a bundle "ingestion-grade" for
# OpenCTI / MISP.
#
# TLP 2.0 (FIRST, August 2022) renamed WHITE to CLEAR and added AMBER+STRICT.
# STIX 2.1 predates it and stix2 refuses any `tlp` marking that is not one of
# the four spec objects, so AMBER+STRICT is emitted the way OpenCTI itself
# exports it (opencti-graphql/src/database/stix-2-1-converter.ts,
# `convertMarkingToStix`): `definition_type: "TLP"`, the name, no
# `definition`, OpenCTI's property extension — and the id OpenCTI fixes for
# it in schema/identifier.js (`MARKING_TLP_AMBER_STRICT`), so an import lands
# on the platform's own object.  stix2validator reports two SHOULD warnings
# on that object ({111}, {201}), accepted by choice like {103}/{302}.
# ---------------------------------------------------------------------------

#: The levels a report can carry, canonical spelling (TLP 2.0 names).
TLP_LEVELS: tuple[str, ...] = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")

_TLP_ALIASES: dict[str, str] = {
    "WHITE": "CLEAR",          # TLP 1.0 name → the same marking-definition
    "CLEAR": "CLEAR",
    "GREEN": "GREEN",
    "AMBER": "AMBER",
    "AMBER+STRICT": "AMBER+STRICT",
    "RED": "RED",
}

#: OpenCTI's property extension (opencti-graphql/src/types/stix-2-1-extensions.ts).
OPENCTI_EXTENSION_ID = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"

#: TLP:AMBER+STRICT as OpenCTI defines and exports it (id from identifier.js).
TLP_AMBER_STRICT = stix2.MarkingDefinition(
    id="marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",
    created="2022-08-02T00:00:00.000Z",     # TLP 2.0, the version that defined the level
    definition_type="TLP",
    name="TLP:AMBER+STRICT",
    extensions={OPENCTI_EXTENSION_ID: {"extension_type": "property-extension",
                                       "order": 4, "color": "#d84315"}},
    allow_custom=True,
)

_TLP_MARKINGS: dict[str, object] = {
    "RED": stix2.TLP_RED,
    "AMBER+STRICT": TLP_AMBER_STRICT,
    "AMBER": stix2.TLP_AMBER,
    "GREEN": stix2.TLP_GREEN,
    "CLEAR": stix2.TLP_WHITE,   # TLP 2.0 naming → STIX 2.1's TLP:WHITE object
}

_PAP_LEVELS: frozenset[str] = frozenset({"RED", "AMBER", "GREEN", "WHITE"})


def normalise_tlp(level: str | None) -> str:
    """`TLP:amber+strict` -> `AMBER+STRICT`, `white` -> `CLEAR`.  Raises
    ValueError on anything else: a marking is never guessed (ADR-0073)."""
    if level is None or not level.strip():
        raise ValueError("a TLP level is required: STIX_TLP in the environment, "
                         "or the report's tlp_level")
    key = "".join(level.split()).upper()
    if key.startswith("TLP:"):
        key = key[4:]
    if key not in _TLP_ALIASES:
        raise ValueError(f"unknown TLP level {level!r}: expected one of "
                         f"{', '.join(TLP_LEVELS)} (a TLP: prefix is accepted; WHITE means CLEAR)")
    return _TLP_ALIASES[key]


def tlp_default() -> str:
    """The TLP a report gets unless it was imported with its own: STIX_TLP,
    validated; AMBER when unset.  Called at API, worker and CLI startup so a
    bad value stops the process instead of marking a bundle wrongly."""
    return normalise_tlp(os.environ.get("STIX_TLP", "AMBER"))


def _tlp_marking(level: str | None):
    """The marking-definition for `level` (the report's own, else the
    STIX_TLP default).  Raises on an unknown level — fail closed."""
    key = normalise_tlp(level) if level and level.strip() else tlp_default()
    return _TLP_MARKINGS[key]


def _pap_marking(level: str | None):
    """Returns a deterministic PAP statement marking-definition, or None."""
    if not level:
        return None
    lvl = level.strip().upper()
    if lvl not in _PAP_LEVELS:
        return None
    # OpenCTI's built-in PAP markings are PAP:CLEAR/GREEN/AMBER/RED; PAP 2.0
    # renamed WHITE to CLEAR, as TLP did.  The same pair gives the same id, so
    # OpenCTI files this marking under its own (ADR-0066).
    pap_id = stix_ids.marking_id("PAP", f"PAP:{'CLEAR' if lvl == 'WHITE' else lvl}")
    return stix2.MarkingDefinition(
        id=pap_id,
        definition_type="statement",
        definition={"statement": f"PAP:{lvl}"},
    )


def _authoring_identity() -> stix2.Identity:
    """Stable Identity SDO naming CTIParsor as the author of all bundle objects.

    created_by_ref on every object points here — to the pipeline that produced
    the intelligence, NOT to the threat actor.  Actor attribution is expressed
    only via the `attributed-to` relationship.
    """
    name = os.environ.get("STIX_AUTHOR_NAME", "CTIParsor").strip() or "CTIParsor"
    ident_id = stix_ids.identity_id(name, "system")
    return stix2.Identity(
        id=ident_id,
        name=name,
        identity_class="system",
        description=(
            "Automated CTI extraction pipeline. Authored the objects in this "
            "bundle. created_by_ref refers to this pipeline as the intelligence "
            "author, not to the threat actor."
        ),
        allow_custom=True,
    )


def _stamp_objects(stix_objects: list, author_id: str, marking_refs: list[str],
                   skip_ids: frozenset[str] = frozenset(),
                   describe: Callable[[dict], None] | None = None,
                   ledger: MappingLedger | None = None,
                   object_aliases: Mapping[str, list[str]] | None = None,
                   object_properties: Mapping[str, Mapping[str, Mapping[str, str]]] | None = None) -> list:
    """Return a copy of `stix_objects` with provenance stamped on each object:
    `object_marking_refs` (all objects) and `created_by_ref` (SDO/SRO only —
    SCOs have neither a `created` timestamp nor a created_by_ref property).
    An object whose id is in `skip_ids` (a baseline object, ADR-0090) is kept
    as it is, like a marking-definition.  `describe`, when given, writes the
    context of each other object into its dict (ADR-0093); an error there
    costs that object its description, never the object, and the ledger
    records it on the object as `stamp_failed` (#997).

    `object_properties` (#975 lot 2, ADR-0139) maps an object id to
    {property: {value: citation}}; each governed property is written with its
    values and every value's citation goes to `x_ctiparsor_citations`.  A
    value without a citation is never written (collect_object_properties
    guarantees it), and an Indicator whose `indicator_types` has no citable
    value ships without the property rather than with an uncited one.

    stix2 objects are immutable and SCOs don't support new_version(), so each is
    round-tripped through JSON — this preserves deterministic IDs (neither
    property contributes to the ID).
    """
    result = []
    for obj in stix_objects:
        if obj.get("type") == "marking-definition" or obj.get("id") in skip_ids:
            result.append(obj)
            continue
        d = json.loads(obj.serialize())
        if describe is not None:
            try:
                describe(d)
            except Exception as exc:
                logger.warning(f"[Stage 4] no context written on {d.get('id')}: {type(exc).__name__}: {exc}")
                if ledger is not None:
                    ledger.annotate(d.get("id"), stamp_failed=f"{type(exc).__name__}: {exc}"[:200])
        if object_aliases and d["id"] in object_aliases:
            d["aliases"] = object_aliases[d["id"]]
        if object_properties and d["id"] in object_properties:
            try:
                _apply_object_properties(d, object_properties[d["id"]])
            except Exception as exc:
                logger.warning(f"[Stage 4] no properties written on {d.get('id')}: "
                               f"{type(exc).__name__}: {exc}")
        if marking_refs:
            existing = list(d.get("object_marking_refs", []))
            for ref in marking_refs:
                if ref not in existing:
                    existing.append(ref)
            d["object_marking_refs"] = existing
        # SDOs/SROs have a 'created' timestamp and may carry created_by_ref;
        # SCOs do not.  Never self-reference the author identity.
        if "created" in d and d.get("id") != author_id:
            d.setdefault("created_by_ref", author_id)
        result.append(stix2.parse(d, allow_custom=True))
    return result


def _display_names(stix_objects: list) -> dict[str, str]:
    """The name each object and relationship reads as in a description (ADR-0093).

    An object's name, else its value, key or ASN, else its first hash.  A
    relationship reads "<source> <verb> <target>" once both its ends have a name.
    Relationships are read in list order, so a relationship whose end is another
    relationship gets a name only when that one comes first.
    """
    names: dict[str, str] = {}
    for obj in stix_objects:
        if _field(obj, "type") == "relationship":
            continue
        name = _object_name(obj)
        if name is not None:
            names[str(_field(obj, "id"))] = name
    for obj in stix_objects:
        # A network-traffic has no name of its own: it reads as its
        # destination (and port), which the first pass named (#338).
        if _field(obj, "type") == "network-traffic":
            names[str(_field(obj, "id"))] = _traffic_name(obj, names)
    for obj in stix_objects:
        if _field(obj, "type") != "relationship":
            continue
        # A missing end gives "", which no name is stored under.
        source = names.get(str(_field(obj, "source_ref") or ""))
        target = names.get(str(_field(obj, "target_ref") or ""))
        if source is not None and target is not None:
            names[str(_field(obj, "id"))] = f"{source} {_field(obj, 'relationship_type')} {target}"
    return names


def _traffic_name(obj, names: Mapping[str, str]) -> str:
    """A network-traffic as "<protocols> traffic to <destination>:<port>"."""
    protocols = [p for p in (_field(obj, "protocols") or []) if isinstance(p, str) and p]
    dst = names.get(str(_field(obj, "dst_ref") or ""))
    port = _field(obj, "dst_port")
    label = f"{'/'.join(protocols).upper()} traffic" if protocols else "Network traffic"
    if dst:
        label += f" to {dst}"
    if port is not None:
        label += f":{port}" if dst else f" to port {port}"
    return label


def _mention_names(obj) -> list[str]:
    """The names a report may use for a named object: its name, its aliases, and
    the forms ATT&CK knows for it (a report that says "Cozy Bear" is about APT29).

    A form the gazetteer policy reviewed as an ordinary word that names an
    object only in a sentence that says so (CONTEXT: "ping", "play") is left
    out: any sentence with the word would be quoted."""
    name = _field(obj, "name")
    found = [n for n in (name, *(_field(obj, "aliases") or [])) if isinstance(n, str)]
    if isinstance(name, str):
        found += sorted(alias_surface_forms(name, str(_field(obj, "type"))))
    if _field(obj, "type") == "attack-pattern":
        # A report often cites the bare ATT&CK id ("T1059.001"): it is a name of
        # the technique too.  find_mentions matches case-insensitively, and an id
        # is never under three characters.
        found += [str(_field(r, "external_id")) for r in _field(obj, "external_references") or []
                  if isinstance(_field(r, "external_id"), str)
                  and str(_field(r, "source_name") or "").lower().startswith("mitre")]
    decisions = gazetteer_policy.decisions()
    return [n for n in found if decisions.get(n.strip().lower()) != "CONTEXT"]


def _cased_forms() -> frozenset[str]:
    """The forms the gazetteer policy reviewed as ordinary words that name an
    object when written with an initial capital (CASE: "Silence", "Tick")."""
    return frozenset(k for k, v in gazetteer_policy.decisions().items() if v == "CASE")


def _object_name(obj) -> str | None:
    """The first of an object's name, value, key, account, AS number and hash, or None."""
    for key in ("name", "value", "key", "command_line"):
        text = _field(obj, key)
        if isinstance(text, str) and text:
            return text
    if _field(obj, "type") == "user-account":
        # No `name` or `value` on a user-account: its id would show in the
        # description instead, against ADR-0093's "no ids" (#338).
        for key in ("display_name", "account_login", "user_id"):
            text = _field(obj, key)
            if isinstance(text, str) and text:
                return text
    if _field(obj, "type") == "autonomous-system" and _field(obj, "number") is not None:
        return f"AS{_field(obj, 'number')}"
    hashes = _field(obj, "hashes")
    if isinstance(hashes, dict) and hashes:
        first = next(iter(hashes.values()))
        return str(first) if first else None
    return None


# ---------------------------------------------------------------------------
# All valid STIX 2.1 relationship types (Section 4 + Appendix B of the spec).
# Used to validate / filter LLM-suggested relationship_type values before
# creating stix2.Relationship objects.
# ---------------------------------------------------------------------------

# Single source of truth lives in models.schemas so the manual relationship API
# accepts exactly the verbs this builder can emit (see STIX_RELATIONSHIP_TYPES).
VALID_REL_TYPES: frozenset[str] = STIX_RELATIONSHIP_TYPES

# Common country name → ISO 3166-1 alpha-2 codes appearing in CTI reports
_COUNTRY_ISO: dict[str, str] = {
    "afghanistan": "AF", "albania": "AL", "algeria": "DZ", "angola": "AO",
    "argentina": "AR", "armenia": "AM", "australia": "AU", "austria": "AT",
    "azerbaijan": "AZ", "bahrain": "BH", "bangladesh": "BD", "belarus": "BY",
    "belgium": "BE", "bolivia": "BO", "brazil": "BR", "bulgaria": "BG",
    "cambodia": "KH", "canada": "CA", "chile": "CL", "china": "CN",
    "colombia": "CO", "croatia": "HR", "cuba": "CU", "czechia": "CZ",
    "czech republic": "CZ", "denmark": "DK", "ecuador": "EC", "egypt": "EG",
    "ethiopia": "ET", "finland": "FI", "france": "FR", "georgia": "GE",
    "germany": "DE", "ghana": "GH", "greece": "GR", "hungary": "HU",
    "india": "IN", "indonesia": "ID", "iran": "IR", "iraq": "IQ",
    "ireland": "IE", "israel": "IL", "italy": "IT", "japan": "JP",
    "jordan": "JO", "kazakhstan": "KZ", "kenya": "KE", "kuwait": "KW",
    "latvia": "LV", "lebanon": "LB", "libya": "LY", "lithuania": "LT",
    "malaysia": "MY", "mexico": "MX", "moldova": "MD", "morocco": "MA",
    "mozambique": "MZ", "myanmar": "MM", "namibia": "NA", "netherlands": "NL",
    "new zealand": "NZ", "nigeria": "NG", "north korea": "KP", "norway": "NO",
    "oman": "OM", "pakistan": "PK", "palestine": "PS", "panama": "PA",
    "peru": "PE", "philippines": "PH", "poland": "PL", "portugal": "PT",
    "qatar": "QA", "romania": "RO", "russia": "RU", "russian federation": "RU",
    "saudi arabia": "SA", "serbia": "RS", "singapore": "SG", "slovakia": "SK",
    "somalia": "SO", "south africa": "ZA", "south korea": "KR", "spain": "ES",
    "sri lanka": "LK", "sudan": "SD", "sweden": "SE", "switzerland": "CH",
    "syria": "SY", "taiwan": "TW", "tajikistan": "TJ", "thailand": "TH",
    "tunisia": "TN", "turkey": "TR", "turkmenistan": "TM", "uganda": "UG",
    "ukraine": "UA", "united arab emirates": "AE", "uae": "AE",
    "united kingdom": "GB", "uk": "GB", "great britain": "GB",
    "united states": "US", "usa": "US", "u.s.": "US", "u.s.a.": "US",
    "uzbekistan": "UZ", "venezuela": "VE", "vietnam": "VN", "yemen": "YE",
    "zimbabwe": "ZW",
}


_MIME_TYPES: dict[str, str] = {
    ".pdf":  "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".csv":  "text/csv",
    ".html": "text/html",
    ".htm":  "text/html",
    ".txt":  "text/plain",
    ".md":   "text/markdown",
}

# A technique entity written as its bare ATT&CK id ("T1059.001", what Stage 2's
# regex finds).  Tactics (TA…) and CAPEC ids are not technique ids.
_BARE_TECHNIQUE_ID = compile_pattern(r"[Tt][0-9]{4}(?:\.[0-9]{3})?")


def _technique_identity(value: str, mitre_id: str | None) -> tuple[str, str | None, bool]:
    """(name, mitre_id, renamed) of the AttackPattern a technique entity becomes.

    A value that is a bare ATT&CK id is that technique: its id when the row
    has none, and its name from the bundled ATT&CK index (ATTACK_RELEASE).
    Named after its id instead, the object would rename the technique OpenCTI
    holds under that id ("PowerShell" became "T1059.001", ADR-0066).  An id
    the release does not hold keeps the value as its name.
    """
    mid = attack_ids.reference_id(mitre_id)
    # isascii first: re2 raises on a lone surrogate, and an id is ASCII anyway.
    if not (value.isascii() and _BARE_TECHNIQUE_ID.fullmatch(value.strip())):
        return value, mid, False
    mid = mid or value.strip().upper()
    name = technique_name_for(mid)
    if not name or name == value:
        return value, mid, False
    return name, mid, True


def _refused_id(mitre_id: str | None) -> str | None:
    """An id left out because it is not written as an ATT&CK or CAPEC id, for the ledger."""
    return mitre_id if (mitre_id or "").strip() and attack_ids.reference_id(mitre_id) is None else None


def _attack_pattern_kwargs(name: str, mitre_id: str | None, external_refs: list, *,
                           description: str | None = None) -> dict:
    """The constructor arguments of an AttackPattern, minus its `id`.

    The run's ATT&CK release gives the technique its `kill_chain_phases` — every
    tactic of the technique, as MITRE's official bundle lists them — and its
    `x_mitre_*` properties (ADR-0107).  `allow_custom` is set only when a custom
    property is present, so a technique the release does not hold (a tactic id, a
    CAPEC id, an unknown id) ships byte-identical to before.
    """
    kwargs: dict = {"name": name, "external_references": external_refs}
    if description is not None:
        kwargs["description"] = description
    props = technique_stix_fields(mitre_id)
    if props:
        kwargs.update(props)
        kwargs["allow_custom"] = True
    return kwargs


def _revoked_id(value: str, mitre_id: str | None) -> attack_ids.Resolution | None:
    """The resolution of a revoked ATT&CK id a technique entity writes (#980), else None.

    The id written is the row's mitre_id, or the value when the row has none.
    """
    written = (mitre_id or "").strip() or value.strip()
    if not written.isascii():
        return None
    res = attack_ids.resolve(written)
    return res if res.status == "revoked" else None


def _revoked_reference(revoked: attack_ids.Resolution, successor: str) -> stix2.ExternalReference:
    """The id the report wrote, kept on its technique as a `report` reference (#980).

    Not a mitre-attack reference: Stage 4b, Stage 4c and ttp_retrieval read those
    as the ids the release holds, and this one is the id it no longer holds.
    """
    return stix2.ExternalReference(
        source_name="report",
        external_id=revoked.written,
        description=f"revoked in ATT&CK {attack_ids.release_version()}, replaced by {successor}",
    )


def _cites(obj: Any, written: str) -> bool:
    """True when `obj` already carries the `report` reference of the id written."""
    return any(_field(r, "source_name") == "report" and _field(r, "external_id") == written
               for r in _field(obj, "external_references") or [])


def _cite_revoked_id(old: Any, ref: stix2.ExternalReference, stix_objects: list,
                     name_to_stix: "_NameIndex", attack_patterns: dict) -> Any:
    """`old` with `ref` added to its external_references, in place of `old` in every
    table that holds it.  Same id, so the edges built later find the new object."""
    data = json.loads(old.serialize())
    data["external_references"] = [*data.get("external_references", []), json.loads(ref.serialize())]
    new = stix2.parse(json.dumps(data), allow_custom=True)
    stix_objects[next(i for i, o in enumerate(stix_objects) if o is old)] = new
    attack_patterns[new.id] = new
    name_to_stix.replace(old, new)
    return new


def _revoked_info(revoked: attack_ids.Resolution | None) -> dict:
    """The ledger facts of a revoked id the report wrote (#980), or none for any other id."""
    if revoked is None:
        return {}
    return {"written": revoked.written, "replaced_by": revoked.mitre_id,
            "attack_release": attack_ids.release_version()}


# Entity types that are technical observables (the regex/defang IoC outputs of
# Stage 2).  Each should map to a STIX SCO and — via _build_stix_pattern — an
# Indicator.  CVE/TTP/named-entity types are intentionally excluded: they become
# Vulnerability/AttackPattern/Malware SDOs, not cyber-observable Indicators.
# The set itself lives in pipeline/ioc_role.py, which also judges the role of
# each observable from its context (#958); imported above as _OBSERVABLE_IOC_TYPES.

# STIX 2.1 cyber-observable (SCO) type strings.  Used to reject spurious
# LLM edges that link a raw observable directly to an attack-pattern (e.g.
# "domain communicates-with T1071.001").  STIX does not forbid such an edge: it
# is not in the suggested tables, and the spec allows custom relationships.
# Dropping it is this project's precision choice (ADR-0012), because the LLM
# emits it as a type error: a technique is expressed via a malware/actor `uses`
# attack-pattern, and the observable is tied to that malware via `indicates`.
# Frontend copy: OBSERVABLE_TYPES in frontend/src/stix/relConstraints.ts.
_OBSERVABLE_SCO_TYPES: frozenset[str] = frozenset({
    "ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr", "mac-addr",
    "autonomous-system", "file", "windows-registry-key", "mutex", "process",
    "user-account", "network-traffic", "software", "artifact",
})


# ADR-0024 Phase A2 -- provenance for the ordinary mapping edges.
# These are not synthesised links: each restates something an extraction stage
# already produced.  "based-on" is structural (the Indicator restates an IoC
# actually found in the text, so it inherits `observed`), while "indicates" and
# "targets" carry a model claim about the document and are therefore `reported`.
# The grade is not bookkeeping: the review-UI auto-accept gate promotes only
# `observed`, so it decides what an analyst has to check by hand.
_EV_OBSERVED = {"x_evidence_label": "observed"}
_EV_REPORTED = {"x_evidence_label": "reported"}


def _association_evidence(assoc: Any) -> dict[str, str]:
    """The properties of the `indicates` an IoC association builds: the sentence, the row or the title
    that links it, when Stage 3i recorded one (#1144; a report analysed before has none)."""
    if not assoc.evidence_text:
        return _EV_REPORTED
    return {**_EV_REPORTED, "x_evidence_text": assoc.evidence_text}


# The targets product is not built when the report names several threat actors
# (ledger `refused` reason, beside the review reasons of Stage 4b).
AMBIGUOUS_ACTOR = "ambiguous_actor"


@dataclass
class _RowEdge:
    """A relationship row as Stage 4 resolves it (`_resolve_row` in
    build_stix_bundle): the edge it ships as, or `dropped` with the facts the
    ledger records beside that reason."""

    source: Any = None
    rel_type: str = ""
    target: Any = None
    changes: list[dict] = field(default_factory=list)
    dropped: str | None = None
    info: dict = field(default_factory=dict)


def _is_spurious_observable_ttp_edge(source, target) -> bool:
    """True for an observable-SCO ↔ attack-pattern edge (a type error the LLM
    sometimes emits).  STIX permits it as a custom relationship; this project
    drops it to protect relationship precision (ADR-0012) — unless its verb is
    `indicates`, which the observable's Indicator states (ADR-0065)."""
    types = {getattr(source, "type", ""), getattr(target, "type", "")}
    return "attack-pattern" in types and bool(types & _OBSERVABLE_SCO_TYPES)


def _route_observables_through_indicators(source, verb: str, target, sco_id_to_indicator: dict):
    """
    ADR-0041, amended by ADR-0062: when exactly one endpoint of a relationship
    is a raw observable (SCO) and the other is an SDO (malware, threat-actor,
    intrusion-set, ...), the observable's Indicator (built from the same value,
    based-on the SCO) stands in for it — unless STIX 2.1 lists `verb` for the
    direct pair.  `malware communicates-with domain-name`, `malware drops file`
    and `infrastructure consists-of <SCO>` are relationships the spec defines
    on the observable itself; routed through the Indicator they lose their verb
    (no table lists `malware communicates-with indicator`), so they stay direct.
    `related-to` is valid between any two objects and names nothing about the
    pair: it is routed (see stix_rel_spec.rel_is_listed).

    Left alone on purpose when both endpoints are observables, or neither is:
    STIX 2.1 has no single correct Relationship-based answer for an
    observable-to-observable fact (the spec's own mechanism for those is
    embedded ref properties, which differ per SCO-type pair and are a
    separate piece of work) — see ADR-0041.

    Returns (source, target) unchanged when no redirect applies, the
    redirected pair when it does, or (None, None) when a redirect was needed
    but sco_id_to_indicator has no Indicator for that observable — the
    caller must drop the edge rather than fall back to the raw SCO.
    """
    source_is_sco = getattr(source, "type", "") in _OBSERVABLE_SCO_TYPES
    target_is_sco = getattr(target, "type", "") in _OBSERVABLE_SCO_TYPES

    if source_is_sco == target_is_sco:
        return source, target

    if rel_is_listed(getattr(source, "type", ""), verb, getattr(target, "type", "")):
        return source, target

    if source_is_sco:
        indicator = sco_id_to_indicator.get(getattr(source, "id", None))
        if indicator is None:
            return None, None
        return indicator, target

    indicator = sco_id_to_indicator.get(getattr(target, "id", None))
    if indicator is None:
        return None, None
    return source, indicator


def verb_ships_as_written(src_type: str, verb: str, tgt_type: str) -> bool:
    """True when Stage 4 ships `verb` unchanged for a src → tgt row or pinned
    rule, False when it ships as ``related-to`` (or, between an observable and
    a technique, drops it).  The decisions of the semantic loop, by type only:
    the observable/technique guard, then the routing through the observable's
    Indicator, then the `rel_is_allowed` downgrade.  `shippedVerbs` in
    frontend/src/stix/relConstraints.ts is the same rule, and
    tests/test_rel_constraints_parity.py holds both to one matrix."""
    verb = (verb or "").strip().lower()
    src_obs, tgt_obs = src_type in _OBSERVABLE_SCO_TYPES, tgt_type in _OBSERVABLE_SCO_TYPES
    if (src_obs and tgt_type == "attack-pattern") or (src_type == "attack-pattern" and tgt_obs):
        return verb == "indicates"
    if rel_is_listed(src_type, verb, tgt_type):
        return True
    if src_obs and not tgt_obs:
        return rel_is_allowed("indicator", verb, tgt_type)
    if tgt_obs and not src_obs:
        return rel_is_allowed(src_type, verb, "indicator")
    return rel_is_allowed(src_type, verb, tgt_type)


def actor_stix_type(name: str, mitre_id: str | None = None) -> str:
    """ADR-0142 — the STIX type a group gets: `intrusion-set` when the ATT&CK
    gazetteer recognises it with a group id (`G…`), `threat-actor` otherwise
    (a group unknown to ATT&CK is not established as tracked over time)."""
    mid = (mitre_id or "").strip().upper()
    if not mid:
        mid = (mitre_id_for(name, "intrusion-set") or "").strip().upper()
    return "intrusion-set" if mid.startswith("G") else "threat-actor"


#: ADR-0142 — `threat-actor` and `intrusion-set` are one "actor" family: a
#: relationship-policy rule written for one type applies to the other (every
#: group was a `threat-actor` before #977, so the stored rules name it).
_POLICY_TYPE_PEER = {"threat-actor": "intrusion-set", "intrusion-set": "threat-actor"}


def _policy_pair_keys(src_type: str, tgt_type: str) -> list[str]:
    """The `pol_index` keys to try for a (source, target) type pair: the exact
    pair first, then the pair with the actor-family peer of either side."""
    srcs = [src_type]
    tgts = [tgt_type]
    if src_type in _POLICY_TYPE_PEER:
        srcs.append(_POLICY_TYPE_PEER[src_type])
    if tgt_type in _POLICY_TYPE_PEER:
        tgts.append(_POLICY_TYPE_PEER[tgt_type])
    return [f"{s}>{t}" for s in srcs for t in tgts]


def _effective_verb(src_type: str, verb: str, tgt_type: str) -> tuple[str, str | None]:
    """The verb Stage 4 tries first for a direct pair: `verb` when STIX lists it,
    else its suggested fallback (#977: `beacons-to`/`exfiltrates-to` towards an
    observable becomes `communicates-with`), else `verb` unchanged — the caller
    then routes through the Indicator or degrades to `related-to`.
    Returns (verb, fallback_reason)."""
    if rel_is_listed(src_type, verb, tgt_type):
        return verb, None
    fb = fallback_verb(src_type, verb, tgt_type)
    if fb is not None and rel_is_listed(src_type, fb, tgt_type):
        return fb, "verb_fallback"
    return verb, None


def _publish_downgrades(downgrades: dict[tuple[str, str, str], int]) -> dict:
    """#963 — the relations Stage 4 rewrote to `related-to`, published per type
    pair: `"<src>><tgt>": {"total": n, "verbs": {verb: n}}`."""
    pairs: dict[str, dict] = {}
    for (src, verb, tgt), n in sorted(downgrades.items()):
        entry = pairs.setdefault(f"{src}>{tgt}", {"total": 0, "verbs": {}})
        entry["total"] += n
        entry["verbs"][verb] = entry["verbs"].get(verb, 0) + n
    return pairs


class _NameIndex:
    """Lower-cased name -> the STIX objects it denotes, one per STIX type.

    One name can denote objects of several types: "Carbanak" is a threat actor
    and a malware, "Mimikatz" a malware and a tool, "PowerShell" a tool and a
    technique.  A bare name -> object table kept only the last one written, so
    every relationship that named it hung on whichever list came last (the
    `targets` edges on the malware, a `uses` towards a technique shipped as
    `related-to` from the tool).  Here each type keeps its own object, and the
    reader says which type it wants, or asks for all of them.

    Two tiers, as before: a name written directly (the emitted name, a
    technique's name or id, a raw entity's value) outranks an alias form of
    another object (the canonical name, the MITRE aliases).
    """

    def __init__(self) -> None:
        self._direct: dict[str, dict[str, Any]] = {}   # key -> stix type -> object
        self._alias: dict[str, dict[str, Any]] = {}

    def add(self, key: str, obj: Any, *, alias: bool = False) -> None:
        stix_type = _field(obj, "type") or ""
        if alias:
            # the first alias form to claim a key keeps it
            self._alias.setdefault(key, {}).setdefault(stix_type, obj)
        else:
            # the last direct write wins within a type
            self._direct.setdefault(key, {})[stix_type] = obj

    def of_type(self, key: str, stix_type: str) -> Any:
        return self._direct.get(key, {}).get(stix_type) or self._alias.get(key, {}).get(stix_type)

    def replace(self, old: Any, new: Any) -> None:
        """`new` takes the place of `old` under every name `old` answers to (#980)."""
        for table in (self._direct, self._alias):
            for by_type in table.values():
                for stix_type, obj in by_type.items():
                    if obj is old:
                        by_type[stix_type] = new

    def candidates(self, key: str) -> dict[str, Any]:
        """type -> object: the key's direct names, else its alias forms (a
        direct name outranks an alias)."""
        return dict(self._direct.get(key) or self._alias.get(key) or {})


def _key(value: str) -> str:
    """Name-index key: stripped and lower-cased, as stix_ids normalises (#784)."""
    return value.strip().lower()


def _denied(rel: Any) -> bool:
    """Whether the row says that the relationship does not hold (ADR-0119)."""
    polarity = getattr(getattr(rel, "assertion", None), "polarity", None)
    return str(getattr(polarity, "value", polarity)) == "denied"


def _row_doubt(rel: Any) -> int:
    """How far the row is from a plain statement of the report (ADR-0156)."""
    assertion = getattr(rel, "assertion", None)
    return assertion_doubt(getattr(assertion, "modality", None), getattr(assertion, "source", None))


def _coref_chain_prop(rel: Any) -> list[dict[str, Any]] | None:
    """#1268 — the `x_coref_chain` custom property of a relationship SRO: the
    relationship's resolved coreference chain (its `coref_chain` field, filled
    by Stage 3's `_attach_coref`) as plain dicts, or None when the quote
    carries no resolved anaphor.  `pipeline/edge_justification.py` reads this
    key to render why an anaphor in the quote (« the group ») was read as the
    named entity.  The worker persists the same chain as
    `relationships.coref_chain_json` (migration v0033), so a bundle rebuilt
    from the DB rows carries it too; until that column lands, a rebuilt SRO
    simply has no chain."""
    chain = getattr(rel, "coref_chain", None)
    if not chain:
        return None
    out: list[dict[str, Any]] = []
    for note in chain:
        dump = getattr(note, "model_dump", None)
        out.append(dump(mode="json") if callable(dump) else dict(note))
    return out or None


def _warn_repeated_ids(objects: list) -> None:
    """Log each id that the bundle's objects repeat: the id and the type only, never a name or a value."""
    seen: set = set()
    reported: set = set()
    for obj in objects:
        oid = _field(obj, "id")
        if oid is None:
            continue
        if oid in seen and oid not in reported:
            logger.warning(f"[Stage 4] id repeated in the bundle: {oid} ({_field(obj, 'type')})")
            reported.add(oid)
        seen.add(oid)


class _BundleBuild:
    """The state and the phases of build_stix_bundle (#1155).

    build_stix_bundle() creates one _BundleBuild and calls run(), which runs the
    phases in the order of run().  __init__ stores the arguments and announces
    the other attributes the phases share, with their types; the phase that
    first sets one is the one that writes it, and later phases read it.  So the
    order is part of the result: an object must be added before a phase
    relates or stamps it, and the bundle lists the objects in the order they
    were added.  Moving a phase can change the bundle.
    """

    def __init__(
        self,
        raw_entities: list[RawEntity],
        llm_result: LLMEnrichmentResult,
        report_name: str,
        *,
        report_text: str,
        original_filename: str,
        source_hash: str | None,
        source_bytes: bytes | None,
        cve_metadata: dict[str, dict] | None,
        relationship_policy: dict | None,
        tlp_level: str | None,
        pap_level: str | None,
        long_distance_infer: Any,
        graph_completion: bool,
        ledger: MappingLedger | None,
        document_anchor: Any,
        baseline: Any,
        refused_relationships: list[RefusedRelationship] | None,
        indicators: bool,
        withheld_entity_names: Mapping[str, str] | None,
        chosen_mentions: Mapping[str, list[Mention]] | None,
        property_infer: Callable[[str, str, list[str]], str] | None,
        generic_review: GenericReview | None,
        report_source: SourceInfo | None,
    ) -> None:
        self.raw_entities = raw_entities
        self.llm_result = llm_result
        self.report_name = report_name
        self.report_text = report_text
        self.original_filename = original_filename
        self.source_hash = source_hash
        self.source_bytes = source_bytes
        self.cve_metadata = cve_metadata
        self.relationship_policy = relationship_policy
        self.tlp_level = tlp_level
        self.pap_level = pap_level
        self.long_distance_infer = long_distance_infer
        self.graph_completion = graph_completion
        self.document_anchor = document_anchor
        self.baseline = baseline
        self.refused_relationships = refused_relationships
        self.indicators = indicators
        self.withheld_entity_names = withheld_entity_names
        self.chosen_mentions = chosen_mentions
        self.property_infer = property_infer
        self.generic_review = generic_review
        self.report_source = report_source
        self.stix_objects: list = []
        self.led = ledger if ledger is not None else MappingLedger()
        self._pol_index: dict[str, dict]
        self.name_to_stix: _NameIndex
        self.value_to_sco: dict[str, object]
        self.entity_scos: list[tuple[RawEntity, object]]
        self.literal_scos: dict[str, dict[str, object]]
        self.literal_ids: set[Any]
        self.literal_folds: dict[str, set[str]]
        self.literal_entity_by_id: dict[str, RawEntity]
        self._role_ctx: ioc_role.ReportContext | None
        self._lazy_report: Callable[[], tuple]
        self._role_by_sco: dict[str, ioc_role.RoleDecision | None]
        self._role_sco_ids: set[str]
        self._entity_by_value: dict[str, RawEntity]
        self._named_seen_ids: dict[str, object]
        self.registered_names: dict[str, dict[str, None]]
        self.ttp_evidence: dict[str, str]
        self.seen_rel_keys: set[tuple]
        self._time_state: dict[tuple, dict]
        self._downgrades: dict[tuple[str, str, str], int]
        self.sco_id_to_indicator: dict[str, object]
        self.benign_sco_ids: set[str]
        self.seen_indicators: set[str]
        self.indicators_by_id: dict[str, object]
        self.build_time: datetime
        self.anchor_data: dict
        self.publication_basis: str
        self.publication_time: datetime
        self.published_reason: str | None
        self.ioc_value_by_key: dict[str, str]
        self._held_rows: dict[int, _RowEdge]
        self._forbidden: dict[tuple[str, str, str], str]
        self._single_actor: bool
        self._pending_product: list[tuple[str, Any, Any, str]]
        self._pin_stats: PinStats
        self.source_mime: str
        self._completion_stats: CompletionStats
        self.merge: Any
        self.reissued_id: str | None
        self.author: stix2.Identity
        self.marking_defs: list
        self.marking_refs: list[str]
        self.skip_ids: frozenset[str]
        self.describe_on: bool
        self.names: dict[str, str]
        self.mention_spans_by_id: dict[str, list[dict]]
        self.mentions: dict[str, list[str]]
        self.mention_text: dict[str, str | None]
        self._export_mentions: bool
        self.object_aliases: dict[str, list[str]]

    def run(self) -> stix2.Bundle:
        # A finalize reaches this without run_document, and Stage 4b catches its
        # own errors: an unknown ATTACK_RELEASE stops the build here (ADR-0087).
        attack_data.current()
        self._index_scos()
        self._decide_roles()
        self._entity_sdos()
        self._named_sdos()
        self._ttp_and_campaign_sdos()
        self._location_identity_coa_sdos()
        self._indicator_sdos()
        self._association_indicators()
        self._ioc_and_rule_indicators()
        self._relationship_landings()
        self._sros()
        self._sro_dates_and_pins()
        self._baseline_and_report_sdo()
        self._markings_and_provenance()
        return self._properties_and_bundle()

    def literal_candidates(self, value: str) -> dict[str, Any]:
        """type -> literal object for `value`: its exact spelling first, else the one
        spelling its case-folded name has; {} when there is none or several."""
        if value in self.literal_scos:
            return self.literal_scos[value]
        spellings = self.literal_folds.get(value.lower(), set())
        return self.literal_scos[next(iter(spellings))] if len(spellings) == 1 else {}

    def candidates(self, value: str) -> dict[str, Any]:
        return {**self.name_to_stix.candidates(value.lower()), **self.literal_candidates(value)}

    def _index_scos(self) -> None:
        # ── Pre-compute policy rule index ────────────────────────────────────────
        # Keyed by "src_stix_type>tgt_stix_type" → rule dict.
        # Only built when the policy is in "enforce" mode; ignored when "auto".
        self._pol_index = {}
        if self.relationship_policy and self.relationship_policy.get("global") != "auto":
            for _rule in self.relationship_policy.get("rules", []) or []:
                # Skip non-dict entries: the policy is operator-supplied JSON, and a
                # malformed rule here used to abort the whole mapping stage.
                if not isinstance(_rule, dict):
                    continue
                _src = _rule.get("src", "")
                _tgt = _rule.get("tgt", "")
                if _src and _tgt:
                    self._pol_index[f"{_src}>{_tgt}"] = _rule

        # Maps name/value (lowercase) → the STIX object of each type that bears it,
        # used to resolve relationships
        self.name_to_stix = _NameIndex()

        # --- SCOs from technical IoCs ---
        scos, self.value_to_sco, self.entity_scos = _map_iocs_to_scos_typed(self.raw_entities, ledger=self.led)
        self.stix_objects.extend(scos)
        self.literal_scos = {}
        self.literal_ids = {_field(sco, "id") for entity, sco in self.entity_scos if has_literal_value(entity)}
        for _value, _sco in self.value_to_sco.items():
            if _field(_sco, "id") not in self.literal_ids:
                self.name_to_stix.add(_value, _sco)
        # Every observable under its value, one per type: a relationship naming
        # "svchost.exe" can reach the mutex as well as the file (#289).
        for _entity, _sco in self.entity_scos:
            if _field(_sco, "id") in self.literal_ids:
                self.literal_scos.setdefault(_entity.value, {})[str(_field(_sco, "type"))] = _sco
            else:
                self.name_to_stix.add(_entity.value.lower(), _sco)

        # A literal artifact named in another case (a relationship or an association
        # that wrote "CMD /C WHOAMI") is reached only when its spelling is the sole one
        # of that case-folded name: two spellings that differ by case stay unresolved.
        self.literal_folds = {}
        for spelling in self.literal_scos:
            self.literal_folds.setdefault(spelling.lower(), set()).add(spelling)
        self.literal_entity_by_id = {str(_field(sco, "id")): entity
                                     for entity, sco in self.entity_scos if has_literal_value(entity)}

    def _role_of(self, sco, value_key: str, entity: RawEntity | None = None) -> ioc_role.RoleDecision | None:
        """The role the report gives this observable, or None — the default
        stays `malicious`, today's behaviour, so a missed rule costs nothing."""
        if self._role_ctx is None:
            return None
        sco_id = str(_field(sco, "id"))
        if sco_id not in self._role_by_sco:
            ent = entity or self._entity_by_value.get(value_key)
            self._role_by_sco[sco_id] = ioc_role.role_for_entity(ent, self._role_ctx) if ent is not None else None
        return self._role_by_sco[sco_id]

    def _figure_origins(self, entity: RawEntity | None) -> list[str] | None:
        """#958 item 4: the figures (`figure:N`) the report's text cites the
        observable in, so a value the vision model transcribed is visible as
        such on the review graph.  None when no mention is in a figure."""
        if self._role_ctx is None or entity is None:
            return None
        if entity.mentions and has_literal_value(entity):
            positions = [m.start for m in entity.mentions if m.mapped and m.start is not None]
        else:
            positions = self._role_ctx.mention_positions(entity.value)
        ords = sorted(set(self._role_ctx.figure_ordinals(positions)))
        return [f"figure:{o}" for o in ords] or None

    def _hold_by_role(self, sco, decision: ioc_role.RoleDecision, value: str | None = None, **extra) -> None:
        """Record that `sco` ships without an Indicator because its role in the
        report is not malicious: on the SCO's ledger entry, and as a dropped
        indicator row when an IoC association named the value."""
        sco_id = str(_field(sco, "id"))
        self._role_sco_ids.add(sco_id)
        self.led.annotate(sco_id, no_indicator=f"role:{decision.role}", role=decision.role,
                          role_reason=decision.reason, role_matched=decision.matched,
                          role_section=decision.section or None,
                          role_sentence=(decision.sentence or "")[:200] or None,
                          figures=extra.pop("figures", None))
        if value is not None:
            self.led.entity(value, "indicator", "dropped", reason=f"role:{decision.role}",
                            role=decision.role, role_reason=decision.reason, **extra)

    def _decide_roles(self) -> None:
        # --- #958 part 1: each observable's role in the sentence that cites it ---
        # Decided from the report's own words (pipeline/ioc_role.py), before any
        # Indicator is built, and only after the list filter (benign_reason, below)
        # had its say.  A non-malicious role holds the Indicator back: the SCO
        # ships, the ledger says the role and why (ADR-0095's shape, ADR-0082's
        # "a reason, visible").
        self._role_ctx = ioc_role.ReportContext(self.report_text) if (ioc_role.enabled() and self.report_text) else None
        # for the first Indicator that needs it
        report_text = self.report_text  # a local: the cached lambda must not keep self alive
        self._lazy_report = functools.cache(lambda: _live_report(report_text))
        if self._role_ctx is not None:
            # One pass over the report indexes every observable value's mentions.
            self._role_ctx.index_values([e.value for e in self.raw_entities
                                         if e.entity_type in _OBSERVABLE_IOC_TYPES
                                         and not (e.mentions and has_literal_value(e))])
        self._role_by_sco = {}
        self._role_sco_ids = set()          # SCOs held back from an Indicator by their role
        # #1263, #1421: a URL is reached under its `_url_key` form first.  Lower-cased, /A would
        # take the key of /a, and give it its role; that key is only for a URL no other one is.
        self._entity_by_value = {_url_value_key(e.value): e for e in self.raw_entities
                                 if e.entity_type in _OBSERVABLE_IOC_TYPES}
        for e in self.raw_entities:
            if e.entity_type == EntityType.URL and e.entity_type in _OBSERVABLE_IOC_TYPES:
                self._entity_by_value.setdefault(e.value.lower(), e)

    def _register_named(self, name: str, stix_type: str, factory, entity_type: str):
        # The STIX type is passed to both lookups (ADR-0021): 23 gazetteer
        # surface forms denote two different MITRE objects — "snake" is both the
        # Turla group and the Uroburos malware — and resolving them type-blind
        # renamed the SDO after the wrong one *and* registered that object's
        # entire alias set here, mis-wiring every later relationship endpoint.
        canon = canonical_name(name, stix_type)
        det_id = stix_ids.named_object_id(stix_type, canon)
        self.registered_names.setdefault(det_id, {})[name] = None
        obj = self._named_seen_ids.get(det_id)
        if obj is None:
            obj = factory(canon, det_id)
            self.stix_objects.append(obj)
            self._named_seen_ids[det_id] = obj
            # A name MITRE files in the other family (an actor named after a
            # malware) keeps its name; the review says what MITRE calls it
            # (audit B 8.1.8).
            conflict = type_conflict(name, stix_type)
            if conflict:
                self.led.entity(name, entity_type, "emitted", obj=obj, reason="type_conflict",
                                mitre_ids=[mid for mid, _ in conflict],
                                mitre_types=sorted({t for _, t in conflict}))
            else:
                self.led.entity(name, entity_type, "emitted", obj=obj,
                                reason="alias_canonical" if canon.lower() != name.lower() else None)
            self.led.object(obj, "entity")
        else:
            # Same name twice, or two aliases of one MITRE object.
            self.led.entity(name, entity_type, "merged", obj=obj,
                            reason="same_value" if str(_field(obj, "name")).lower() == name.lower()
                            else "alias_canonical")
        # Resolve this entity by the emitted name, its canonical, and every alias,
        # under its own STIX type: another type's object of the same name stays.
        self.name_to_stix.add(name.lower(), obj)
        self.name_to_stix.add(canon.lower(), obj, alias=True)
        for form in alias_surface_forms(name, stix_type):
            self.name_to_stix.add(form, obj, alias=True)
        return obj

    def _entity_sdos(self) -> None:
        # --- SDOs from pipeline-detected entity types (infrastructure, intrusion_set, etc.) ---
        _sdo_entity_types = {
            EntityType.INFRASTRUCTURE,
            EntityType.INTRUSION_SET,
            EntityType.LOCATION,
            EntityType.IDENTITY,
            EntityType.CAMPAIGN,
            EntityType.INCIDENT,
        }
        # The STIX type each of them becomes: a same-named object of another type
        # (a DOMAIN example.com) is not this one (#782).
        _sdo_stix_type = {
            EntityType.INFRASTRUCTURE: "infrastructure",
            EntityType.INTRUSION_SET: "intrusion-set",
            EntityType.LOCATION: "location",
            EntityType.IDENTITY: "identity",
            EntityType.CAMPAIGN: "campaign",
            EntityType.INCIDENT: "incident",
        }
        for entity in self.raw_entities:
            if entity.entity_type not in _sdo_entity_types:
                continue
            key = _key(entity.value)
            existing = self.name_to_stix.of_type(key, _sdo_stix_type[entity.entity_type])
            if existing is not None:
                self.led.entity(entity.value, entity.entity_type.value, "merged",
                                obj=existing, reason="same_value")
                continue
            sdo = _entity_to_sdo(entity)
            if sdo is not None:
                self.stix_objects.append(sdo)
                self.name_to_stix.add(key, sdo)
                self.led.entity(entity.value, entity.entity_type.value, "emitted", obj=sdo)
                self.led.object(sdo, "entity")
            else:
                # A Location needs an ISO country (STIX 2.1 forbids a name-only
                # one); every other type here only fails on invalid input.
                self.led.entity(entity.value, entity.entity_type.value, "dropped",
                                reason="no_iso_country" if entity.entity_type == EntityType.LOCATION
                                else "not_representable")

        # --- SDOs from LLM results ---
        # Deduplicate case-insensitively AND canonicalise MITRE aliases before
        # creating SDOs, so that "APT29"/"apt29" — and "APT34"/"OilRig" (the same
        # MITRE group G0049) — collapse into a SINGLE SDO instead of two nodes.
        #
        # The deterministic id is derived from the *canonical* name, so every alias
        # of the same entity resolves to one id.  Every alias surface form is also
        # registered in name_to_stix, so a relationship that names the entity by any
        # alias still resolves to this node (fixes the dangling edges the grounding
        # benchmark surfaced — ADR-0012).
        self._named_seen_ids = {}
        self.registered_names = {}

    def _named_sdos(self) -> None:
        for actor_name in self.llm_result.threat_actors:
            # ADR-0142: a group the ATT&CK gazetteer knows (G… id) ships as
            # intrusion-set; an unknown group stays threat-actor.  The ledger keeps
            # the extracted entity's type (threat_actor, as the raw-entity branch
            # below does): the review rows in the DB are keyed by (value,
            # entity_type) and bundle_export joins on it; the shipped type is on
            # the entry as `stix_type`.
            _actor_type = actor_stix_type(actor_name)
            self._register_named(
                actor_name, _actor_type,
                (lambda n, i: stix2.IntrusionSet(name=n, id=i)) if _actor_type == "intrusion-set"
                else (lambda n, i: stix2.ThreatActor(name=n, id=i)),
                EntityType.THREAT_ACTOR.value,
            )

        for malware_name in self.llm_result.malware_families:
            self._register_named(
                malware_name, "malware",
                lambda n, i: stix2.Malware(name=n, is_family=True, id=i),
                EntityType.MALWARE.value,
            )

        for tool_name in self.llm_result.tools:
            self._register_named(
                tool_name, "tool",
                lambda n, i: stix2.Tool(name=n, id=i),
                EntityType.TOOL.value,
            )

        # Named entities reach this function through the LLM's lists only.  A
        # pipeline run also passes the NER/gazetteer ones as raw entities, and
        # nothing here maps those: one the LLM did not echo is not in this bundle
        # (finalize routes every stored row into the lists, so a rebuild has it).
        # Say so instead of letting it vanish (ADR-0061).
        _named_stix_type = {EntityType.MALWARE: "malware", EntityType.THREAT_ACTOR: "threat-actor",
                            EntityType.TOOL: "tool"}
        for entity in self.raw_entities:
            _want = _named_stix_type.get(entity.entity_type)
            if _want is None:
                continue
            if entity.entity_type == EntityType.THREAT_ACTOR:
                # ADR-0142: the raw actor row meets the object under the type the
                # gazetteer rule gives it (intrusion-set for a G… id).
                _want = actor_stix_type(entity.value, entity.mitre_id)
            _hit = self.name_to_stix.of_type(entity.value.lower(), _want)
            if _hit is not None:
                self.led.entity(entity.value, entity.entity_type.value, "merged", obj=_hit,
                                reason="same_value" if str(_field(_hit, "name")).lower() == entity.value.lower()
                                else "alias_canonical")
            else:
                self.led.entity(entity.value, entity.entity_type.value, "dropped",
                                reason="not_in_llm_lists")

        _ttp_seen_ids: dict[str, object] = {}
        # The verbatim quote Stage 3f verified for each technique, by the attack-pattern's
        # id: it goes into the object's description when the bundle is stamped (ADR-0107).
        self.ttp_evidence = {}
        _ids_by_name = _attack_ids_by_name(self.llm_result.ttps)
        for ttp in self.llm_result.ttps:
            external_refs = []
            # The same technique named once with its id and once without is one object (#1684).
            ttp_mitre_id = attack_ids.reference_id(ttp.mitre_id if (ttp.mitre_id or "").strip() else _ids_by_name.get(
                ttp.technique_name.strip().lower()))
            if ttp_mitre_id:
                # stripped: attack_pattern_id() below normalises the same way, so a
                # padded id ("T1566.001 ") is the same technique — its external_id
                # and url must not carry the padding (#1264).
                mid = ttp_mitre_id.strip()
                # Route by ID family:
                #   CAPEC-NNN  → Common Attack Pattern Enumeration and Classification
                #   TA0NNN     → MITRE ATT&CK tactic
                #   T1NNN[.NNN] → MITRE ATT&CK technique / sub-technique
                #
                # The stix2validator enforces that external references whose external_id
                # matches CAPEC-N+ format MUST have source_name="capec" (not "mitre-attack").
                # Routing CAPEC IDs to source_name="mitre-attack" is the STIX 2.1 spec
                # violation that marks the bundle Invalid with error {104}.
                if mid.upper().startswith("CAPEC-"):
                    capec_num = mid.split("-", 1)[1]
                    ref_source = "capec"
                    ref_url = f"https://capec.mitre.org/data/definitions/{capec_num}.html"
                elif mid.upper().startswith("TA"):
                    ref_source = "mitre-attack"
                    ref_url = f"https://attack.mitre.org/tactics/{mid}/"
                else:
                    ref_source = "mitre-attack"
                    ref_url = f"https://attack.mitre.org/techniques/{mid.replace('.', '/')}/"
                external_refs.append(
                    stix2.ExternalReference(
                        source_name=ref_source,
                        external_id=mid,
                        url=ref_url,
                    )
                )
            # The ATT&CK id when there is one, else the name — as OpenCTI (ADR-0066)
            ttp_id = stix_ids.attack_pattern_id(ttp.technique_name, ttp_mitre_id)
            # Two TTPs with the same ATT&CK id (or the same name) are one object (#777):
            # both names resolve to it, and the ids in the bundle stay unique.
            seen = _ttp_seen_ids.get(ttp_id)
            if seen is not None:
                # The first TTP with this id wins: the duplicate's description and
                # external_refs are not merged into it. The ledger keeps "merged".
                # Its verified quote is kept when the first one has none (#1684).
                if ttp.evidence_text and ttp.evidence_text.strip():
                    self.ttp_evidence.setdefault(ttp_id, ttp.evidence_text)
                self.name_to_stix.add(ttp.technique_name.lower(), seen)
                if ttp_mitre_id:
                    self.name_to_stix.add(ttp_mitre_id.lower(), seen)
                self.led.entity(ttp.technique_name, EntityType.TTP.value, "merged", obj=seen,
                                reason="same_technique" if ttp_mitre_id else "same_value",
                                mitre_id=ttp_mitre_id)
                continue
            obj = stix2.AttackPattern(
                id=ttp_id,
                **_attack_pattern_kwargs(ttp.technique_name, ttp_mitre_id, external_refs,
                                         description=ttp.description or ""),
            )
            if ttp.evidence_text and ttp.evidence_text.strip():
                self.ttp_evidence[ttp_id] = ttp.evidence_text
            _ttp_seen_ids[ttp_id] = obj
            self.stix_objects.append(obj)
            self.name_to_stix.add(ttp.technique_name.lower(), obj)
            if ttp_mitre_id:
                self.name_to_stix.add(ttp_mitre_id.lower(), obj)
            self.led.entity(ttp.technique_name, EntityType.TTP.value, "emitted", obj=obj,
                            mitre_id=ttp_mitre_id, malformed_id=_refused_id(ttp.mitre_id))
            self.led.object(obj, "entity", no_tactic=no_tactic_reason(ttp_mitre_id))

    def _ttp_and_campaign_sdos(self) -> None:
        attack_patterns = {o.id: o for o in self.stix_objects if _field(o, "type") == "attack-pattern"}
        # Manually annotated technique / tactic / procedure / ttp entities → AttackPattern SDOs.
        # Guard: skip if an AttackPattern with the same name or MITRE ID was already created
        # by the llm_result.ttps loop above — avoids duplicate SDOs in the bundle.
        # The ids are standard ids too: two values the name keys tell apart ("Foo",
        # "Foo ") can still be one object, and one id must not ship twice.
        for entity in self.raw_entities:
            if entity.entity_type in (EntityType.TECHNIQUE, EntityType.TACTIC,
                                       EntityType.PROCEDURE, EntityType.TTP):
                # A revoked id (#980) is the technique that replaced it: the object is
                # that one, and the id the report wrote stays on it as a reference.
                revoked = _revoked_id(entity.value, entity.mitre_id)
                value, row_mitre = entity.value, entity.mitre_id
                if revoked is not None:
                    if entity.value.isascii() and _BARE_TECHNIQUE_ID.fullmatch(entity.value.strip()):
                        value = revoked.mitre_id
                    row_mitre = revoked.mitre_id
                name, mitre_id, renamed = _technique_identity(value, row_mitre)
                ap_id = stix_ids.attack_pattern_id(name, mitre_id)
                key = value.lower()
                id_key = mitre_id.lower() if mitre_id else None
                by_name = self.name_to_stix.of_type(key, "attack-pattern")
                by_id = self.name_to_stix.of_type(id_key, "attack-pattern") if id_key else None
                # Its standard id under another value ("Foo "), or its ATT&CK name
                # already here without the id: one object still, which this row's
                # value and id now resolve to as well.
                by_identity = attack_patterns.get(ap_id) or (
                    self.name_to_stix.of_type(name.lower(), "attack-pattern") if renamed else None)
                hit = by_name or by_id or by_identity
                if hit:
                    # already created from llm_result.ttps
                    if not (by_name or by_id):
                        self.name_to_stix.add(key, hit)
                        if id_key:
                            self.name_to_stix.add(id_key, hit)
                    if revoked is not None and not _cites(hit, revoked.written):
                        hit = _cite_revoked_id(hit, _revoked_reference(revoked, revoked.mitre_id), self.stix_objects,
                                               self.name_to_stix, attack_patterns)
                    if revoked is not None:
                        # A relationship the model wrote to the revoked id ("uses T1562")
                        # resolves its end by that id: it names this object too.
                        self.name_to_stix.add(revoked.written.lower(), hit)
                    self.led.entity(entity.value, entity.entity_type.value, "merged", obj=hit,
                                    reason=("attack_id_revoked" if revoked is not None else
                                            "same_value" if by_name or not mitre_id else "same_technique"),
                                    mitre_id=entity.mitre_id, **_revoked_info(revoked))
                    continue
                ext_refs = []
                if mitre_id:
                    mid = mitre_id
                    # Same CAPEC / tactic / technique routing as the LLM TTP loop above.
                    # CAPEC IDs require source_name="capec"; mixing them with "mitre-attack"
                    # triggers stix2validator error {104} and marks the bundle Invalid.
                    if mid.upper().startswith("CAPEC-"):
                        capec_num = mid.split("-", 1)[1]
                        ref_source = "capec"
                        ref_url = f"https://capec.mitre.org/data/definitions/{capec_num}.html"
                    elif mid.upper().startswith("TA"):
                        ref_source = "mitre-attack"
                        ref_url = f"https://attack.mitre.org/tactics/{mid}/"
                    else:
                        ref_source = "mitre-attack"
                        ref_url = f"https://attack.mitre.org/techniques/{mid.replace('.', '/')}/"
                    ext_refs.append(stix2.ExternalReference(
                        source_name=ref_source,
                        external_id=mid,
                        url=ref_url,
                    ))
                if revoked is not None:
                    ext_refs.append(_revoked_reference(revoked, revoked.mitre_id))
                # OpenCTI's standard id, as for the LLM TTPs above (ADR-0066): the
                # same technique lands on the same object from one build to the next.
                obj = stix2.AttackPattern(
                    id=ap_id,
                    **_attack_pattern_kwargs(name, mitre_id, ext_refs),
                )
                self.stix_objects.append(obj)
                attack_patterns[ap_id] = obj
                self.name_to_stix.add(key, obj)
                self.name_to_stix.add(name.lower(), obj)
                if id_key:
                    self.name_to_stix.add(id_key, obj)
                if revoked is not None:
                    self.name_to_stix.add(revoked.written.lower(), obj)   # "uses T1562" ends here too
                # A rename is a rewrite: the ledger says which release named it (ADR-0061),
                # and a revoked id says what the report wrote and what replaced it (#980).
                rename_info = _revoked_info(revoked) or {
                    "attack_release": attack_data.current().version if renamed else None}
                self.led.entity(entity.value, entity.entity_type.value, "emitted", obj=obj,
                                reason=("attack_id_revoked" if revoked is not None else
                                        "attack_id_named" if renamed else None),
                                mitre_id=mitre_id, malformed_id=_refused_id(entity.mitre_id), **rename_info)
                self.led.object(obj, "entity", no_tactic=no_tactic_reason(mitre_id))

        for entity in self.raw_entities:
            if entity.entity_type == EntityType.CVE:
                # Whitespace is not part of the CVE: named_object_id() strips, so
                # the dedup key, the id and every emitted field must strip too —
                # else "CVE-2024-1234 " slips past the key check and ships a second
                # SDO under the same id, with an invalid NVD url (#1264).
                val = entity.value.strip()
                key = val.lower()
                vuln_id = stix_ids.named_object_id("vulnerability", val)
                existing = self.name_to_stix.of_type(key, "vulnerability") or next(
                    (o for o in self.stix_objects if getattr(o, "id", None) == vuln_id), None)
                if existing:
                    # same CVE from a second source — don't create duplicate SDO
                    self.led.entity(entity.value, EntityType.CVE.value, "merged",
                                    obj=existing, reason="same_value")
                    continue
                # `x_cvss_*`, not `x_mitre_cvss_*`: this comes from CIRCL/NVD, and the
                # `x_mitre_` namespace would assert a MITRE provenance the value does
                # not have.  The vector is only emitted when present — a null custom
                # property is worse than an absent one for a consumer.
                kwargs: dict = {}
                if self.cve_metadata and val in self.cve_metadata:
                    meta = self.cve_metadata[val]
                    if meta.get("description"):
                        kwargs["description"] = meta["description"]
                    if meta.get("cvss_score") is not None:
                        custom: dict = {"x_cvss_v3_score": meta["cvss_score"]}
                        if meta.get("cvss_vector"):
                            custom["x_cvss_v3_vector"] = meta["cvss_vector"]
                        kwargs["custom_properties"] = custom

                obj = stix2.Vulnerability(
                    name=val,
                    external_references=[
                        stix2.ExternalReference(
                            source_name="cve",
                            external_id=val,
                            url=f"https://nvd.nist.gov/vuln/detail/{val}",
                        )
                    ],
                    id=vuln_id,
                    **kwargs
                )
                self.stix_objects.append(obj)
                self.name_to_stix.add(key, obj)
                self.led.entity(entity.value, EntityType.CVE.value, "emitted", obj=obj)
                self.led.object(obj, "entity")

        # #977 — one Campaign SDO per campaign the report names: the `campaigns`
        # list, plus the legacy `campaign_name` slot when it names another one.
        _campaign_names: list[str] = []
        for _c in getattr(self.llm_result, "campaigns", ()) or ():
            if _c.name and _c.name.strip() and _c.name.strip().lower() not in {n.lower() for n in _campaign_names}:
                _campaign_names.append(_c.name.strip())
        if self.llm_result.campaign_name and self.llm_result.campaign_name.strip() \
                and self.llm_result.campaign_name.strip().lower() not in {n.lower() for n in _campaign_names}:
            _campaign_names.insert(0, self.llm_result.campaign_name.strip())
        # ADR-0052 on the #977 list: an active deny row on a campaign name removes it
        # here as well — `without_denied_listed` does not read `campaigns`, and this
        # stamping is the one gate every path (pipeline, CLI, finalize) crosses.
        from pipeline.overrides import is_denied
        _kept_campaign_names: list[str] = []
        for _n in _campaign_names:
            if is_denied(_n, "campaign"):
                self.led.entity(_n, EntityType.CAMPAIGN.value, "dropped", reason="denied")
            else:
                _kept_campaign_names.append(_n)
        _campaign_names = _kept_campaign_names
        for _camp_name in _campaign_names:
            _camp_key = _camp_name.lower()
            campaign_id = stix_ids.named_object_id("campaign", _camp_name)
            # A raw Campaign entity of that name may already be in the bundle, spelt
            # differently (the id is normalised, the key is not): find it by id too.
            _camp_existing = (self.name_to_stix.of_type(_camp_key, "campaign")
                              or next((o for o in self.stix_objects if getattr(o, "id", None) == campaign_id), None))
            if _camp_existing is None:
                obj = stix2.Campaign(name=_camp_name, id=campaign_id)
                self.stix_objects.append(obj)
                self.name_to_stix.add(_camp_key, obj)
                self.led.entity(_camp_name, EntityType.CAMPAIGN.value, "emitted", obj=obj)
                self.led.object(obj, "entity")
            else:
                self.led.entity(_camp_name, EntityType.CAMPAIGN.value, "merged",
                                obj=_camp_existing, reason="same_value")

    def _note_downgrade(self, src_type: str, verb: str, tgt_type: str) -> None:
        key = (src_type, verb, tgt_type)
        self._downgrades[key] = self._downgrades.get(key, 0) + 1

    def _based_on(self, indicator, sco) -> None:
        rel = _add_relationship(self.stix_objects, indicator, "based-on", sco, confidence=0.9,
                                pol_index=None, seen=self.seen_rel_keys, custom=_EV_OBSERVED,
                                ledger=self.led, downgrades=self._downgrades)
        if rel is not None:
            self.led.object(rel, "ioc_based_on")

    def _location_identity_coa_sdos(self) -> None:
        # --- Location SDOs (targeted countries) ---
        # One stix2.Location per country; linked via targets SRO from threat actors later.
        # These come from the LLM's targeted_countries list, not from entity rows:
        # the ledger records them with input="targeted_country" (ADR-0061).
        for country in self.llm_result.targeted_countries:
            try:
                iso2 = _COUNTRY_ISO.get(country.strip().lower())
                if not iso2:
                    # Skip countries we can't map to a valid ISO code; using
                    # region="unknown" is not in the STIX 2.1 vocabulary and would
                    # fail strict validation.
                    self.led.entity(country, EntityType.LOCATION.value, "dropped",
                                    reason="no_iso_country", input="targeted_country")
                    continue
                # Dedup: a Location for this country may already exist — from a
                # pipeline LOCATION RawEntity (stored under the bare value key) or
                # from an earlier iteration of this loop.  Creating a second one
                # produces a duplicate STIX object with an identical deterministic id
                # (and a duplicated entry in Report.object_refs), which fails STIX
                # validation.  Reuse the existing object and register it under the
                # "location:" key so the targets SRO below still resolves it.
                existing = (self.name_to_stix.of_type(f"location:{_key(country)}", "location")
                            or self.name_to_stix.of_type(_key(country), "location"))
                if existing is not None:
                    self.name_to_stix.add(f"location:{_key(country)}", existing)
                    self.led.entity(country, EntityType.LOCATION.value, "merged", obj=existing,
                                    reason="same_value", input="targeted_country")
                    continue
                location_id = stix_ids.location_id(country)
                obj = stix2.Location(name=country, country=iso2, id=location_id)
                self.stix_objects.append(obj)
                self.name_to_stix.add(f"location:{_key(country)}", obj)
                self.led.entity(country, EntityType.LOCATION.value, "emitted", obj=obj,
                                input="targeted_country")
                self.led.object(obj, "targeted_country")
            except Exception:
                self.led.entity(country, EntityType.LOCATION.value, "dropped",
                                reason="not_representable", input="targeted_country")

        # --- Identity SDOs (targeted sectors) ---
        # Represents a class of organisations in that sector
        for sector in self.llm_result.targeted_sectors:
            try:
                # Dedup: an Identity for this sector may already exist — from a
                # pipeline IDENTITY RawEntity (stored under the bare value key) or
                # from an earlier iteration of this loop.  See the targeted_countries
                # dedup above — a duplicate identical-id Identity fails validation.
                existing = (self.name_to_stix.of_type(f"identity:{_key(sector)}", "identity")
                            or self.name_to_stix.of_type(_key(sector), "identity"))
                if existing is not None:
                    self.name_to_stix.add(f"identity:{_key(sector)}", existing)
                    self.led.entity(sector, EntityType.IDENTITY.value, "merged", obj=existing,
                                    reason="same_value", input="targeted_sector")
                    continue
                identity_id = stix_ids.identity_id(sector, "class")
                obj = stix2.Identity(name=sector, identity_class="class", id=identity_id)
                self.stix_objects.append(obj)
                self.name_to_stix.add(f"identity:{_key(sector)}", obj)
                self.led.entity(sector, EntityType.IDENTITY.value, "emitted", obj=obj,
                                input="targeted_sector")
                self.led.object(obj, "targeted_sector")
            except Exception:
                self.led.entity(sector, EntityType.IDENTITY.value, "dropped",
                                reason="not_representable", input="targeted_sector")

        # --- CourseOfAction SDOs (recommended mitigations) ---
        _coa_seen_ids: dict[str, object] = {}
        for coa in self.llm_result.course_of_action:
            try:
                coa_id = stix_ids.course_of_action_id(coa)
                # "Enable MFA" and "enable mfa" are one mitigation: one object (#780)
                seen = _coa_seen_ids.get(coa_id)
                if seen is not None:
                    self.name_to_stix.add(f"coa:{coa.lower()}", seen)
                    self.led.entity(coa, "course-of-action", "merged", obj=seen,
                                    reason="same_value", input="course_of_action")
                    continue
                obj = stix2.CourseOfAction(name=coa, id=coa_id)
                _coa_seen_ids[coa_id] = obj
                self.stix_objects.append(obj)
                self.name_to_stix.add(f"coa:{coa.lower()}", obj)
                self.led.object(obj, "course_of_action")
            except Exception as exc:
                # Never silently (ADR-0061): the review graph shows the row, the
                # bundle does not have it, and the ledger says why.
                logger.warning(f"[Stage 4] course of action not built: {coa!r}: {type(exc).__name__}: {exc}")
                self.led.entity(coa, "course-of-action", "dropped", reason="build_failed",
                                input="course_of_action", error=f"{type(exc).__name__}: {exc}")

        # Shared dedup set for ALL Relationship SROs created below (indicates,
        # based-on, targets, and the semantic relationships loop).  Keyed by
        # (source_id, rel_type, target_id) so a repeated logical edge is emitted once.
        self.seen_rel_keys = set()
        # rel_key -> the dates every row landing on that edge carried (ADR-0063 §6):
        # the SRO's index, the union of their assertions, and each row's ledger
        # entry with its own assertions.  Applied once, after the loop, so an edge
        # a later duplicate merges into keeps every date — including an edge Stage
        # 4 generated (a `targets` from the targeted-country lists) that an LLM row
        # with dates repeats.
        self._time_state = {}
        # #963 — every relation rewritten to `related-to` (verb not suggested for the
        # pair), counted by (source type, asked verb, target type) and published on the
        # Report's x_synthesis_stats as related_to_downgrades.
        self._downgrades = {}



        # Indicator ─based-on→ SCO, directly (ADR-0061).  This used to go through an
        # ObservedData wrapper (SCO ◄─object_refs─ observed-data ◄─based-on─
        # indicator), the chain STIX 2.1 suggests.  That ObservedData asserted a
        # sighting nobody made — first/last_observed were the build time — and hid
        # the observable the analyst extracted behind an object they never saw.
        # The direct edge is spec-legal; only the strict best-practice check ({202})
        # reports it.  No policy override: this edge is the Indicator's derivation,
        # not a claim a pinned rule may rewrite.

    # --- Relationship rows: how each one resolves ---
    # Defined before the IoC associations, which resolve the rows that do not
    # ship as each Indicator is built (`_association_refused`, below); the
    # relationship loop further down resolves every row through the same code.
    # An end that names objects of several types (two of the LLM's lists, or a
    # list and a technique or a raw entity) is resolved to the type the verb
    # expects (stix_rel_spec.rel_is_allowed).  When several types remain
    # possible, or none, the row is dropped as `ambiguous_name` rather than hung
    # on whichever object was written last.
    def _verb_fits(self, s, verb: str, t) -> bool:
        # What the loop below does to the pair, so that "fits" means "the verb
        # would ship as written".  The verb judged is the row's, not a policy
        # pin: a pin is the operator's override of a pair already resolved.
        if _is_spurious_observable_ttp_edge(s, t):
            if verb != "indicates":
                return False
            if getattr(s, "type", "") == "attack-pattern":
                s, t = t, s
        verb, _ = _effective_verb(getattr(s, "type", ""), verb, getattr(t, "type", ""))
        s, t = _route_observables_through_indicators(s, verb, t, self.sco_id_to_indicator)
        return (s is not None and t is not None
                and rel_is_allowed(getattr(s, "type", ""), verb, getattr(t, "type", "")))


    def _pick_by_verb(self, src_cands: dict, relationship_type: str, tgt_cands: dict):
        if len(src_cands) == 1 and len(tgt_cands) == 1:
            return next(iter(src_cands.values())), next(iter(tgt_cands.values()))
        asked = relationship_type.strip().lower()
        verb = asked if asked in VALID_REL_TYPES else "related-to"
        fits = [(s, t) for s in src_cands.values() for t in tgt_cands.values()
                if self._verb_fits(s, verb, t)]
        # An object paired with itself says nothing and is dropped below as a
        # self-loop: it is a reading only when no other pair fits.
        fits = [(s, t) for s, t in fits if s is not t] or fits[:1]
        return fits[0] if len(fits) == 1 else (None, None)


    def _targeted_candidates(self, value: str) -> dict:
        key = value.lower()
        obj = (self.name_to_stix.of_type(f"location:{key}", "location")
               or self.name_to_stix.of_type(f"identity:{key}", "identity"))
        return {} if obj is None else {_field(obj, "type"): obj}


    def _resolve_row(self, rel, targeted: bool = False) -> _RowEdge:
        """Where a relationship row lands: its endpoints and verb once resolved,
        routed and checked, each rewrite in `changes`; or, when it cannot ship,
        why (`dropped`) with the ledger facts that go with it.  The rows that
        ship and the ones Stage 4 may not build back (ADR-0013, amendment
        2026-10-26) go through it alike, so both name one triple.

        `targeted` also finds a name only the targeted-country and -sector
        lists put in the bundle (keyed `location:` / `identity:`, not by bare
        name): a row that does not ship is matched against the targets product,
        which builds edges to those objects."""
        src_cands = self.candidates(rel.source_value)
        tgt_cands = self.candidates(rel.target_value)
        if targeted:
            src_cands = src_cands or self._targeted_candidates(rel.source_value)
            tgt_cands = tgt_cands or self._targeted_candidates(rel.target_value)

        if not src_cands or not tgt_cands:
            return _RowEdge(dropped="unresolved_both" if not src_cands and not tgt_cands
                            else "unresolved_source" if not src_cands else "unresolved_target")

        source, target = self._pick_by_verb(src_cands, rel.relationship_type, tgt_cands)
        if source is None:
            return _RowEdge(dropped="ambiguous_name",
                            info={"source_candidates": sorted(o.id for o in src_cands.values()),
                                  "target_candidates": sorted(o.id for o in tgt_cands.values())})

        # An edge from an object to itself says nothing.  It is not the LLM
        # inventing one: `name_to_stix` resolves aliases, so two distinct
        # surface forms in the same sentence collapse onto one id — measured on
        # the stored bundles, "Sandworm" / "Sandworm Team" and an EXARAMEL alias
        # pair produced `related-to` and `drops` edges onto themselves.  The
        # `seen_rel_keys` dedup cannot catch these: each is a single edge, not a
        # repeat.  `_pin_edge_key` and `_rewrite_refs` already refuse self-pairs;
        # this is the path that did not.
        if source.id == target.id:
            return _RowEdge(dropped="self_loop", info={"stix_ref": source.id})

        changes: list[dict] = []

        # Precision guard: drop spurious observable-SCO ↔ attack-pattern edges
        # (e.g. "domain communicates-with T1071.001") rather than emitting them
        # as a noisy `related-to`.  See _is_spurious_observable_ttp_edge.
        # `indicates` is the exception (ADR-0065): STIX lists `indicator
        # indicates attack-pattern`, so the observable's Indicator states it —
        # routed below like any observable opposite an SDO.  It used to be
        # dropped too, so an analyst's accepted "IoC indicates technique" never
        # shipped.  Written the other way round, the row is turned around.
        if _is_spurious_observable_ttp_edge(source, target):
            if rel.relationship_type.strip().lower() != "indicates":
                return _RowEdge(dropped="observable_to_attack_pattern",
                                info={"source_ref": source.id, "target_ref": target.id})
            if getattr(source, "type", "") == "attack-pattern":
                changes.append({"kind": "direction", "from": source.id, "to": target.id})
                source, target = target, source

        # Normalise and validate relationship type against the STIX 2.1 spec
        asked = rel.relationship_type.strip().lower()
        rel_type = asked
        if rel_type not in VALID_REL_TYPES:
            rel_type = "related-to"   # safe fallback for any LLM hallucination
            changes.append({"kind": "verb", "from": asked, "to": rel_type,
                            "reason": "unknown_verb"})

        # #977: a verb STIX does not list for the direct pair first tries its
        # suggested fallback (beacons-to/exfiltrates-to towards an observable →
        # communicates-with), so the edge keeps a typed verb on the observable
        # instead of being routed to its Indicator and degraded to related-to.
        _fb_verb, _fb_reason = _effective_verb(getattr(source, "type", ""), rel_type,
                                               getattr(target, "type", ""))
        if _fb_verb != rel_type:
            changes.append({"kind": "verb", "from": rel_type, "to": _fb_verb, "reason": _fb_reason})
            rel_type = _fb_verb

        # ADR-0041, amended by ADR-0062: an observable opposite an SDO is
        # replaced by its Indicator (or the edge is dropped) unless STIX lists
        # the verb for the direct pair.  The verb judged is the one the direct
        # edge would carry: the row's, or the policy's pin for that pair of
        # types.  A routed edge then takes the policy of the pair it lands on.
        orig_source, orig_target = source, target
        source, target = _route_observables_through_indicators(
            source, _apply_policy(rel_type, source, target, self._pol_index), target,
            self.sco_id_to_indicator,
        )
        if source is None or target is None:
            benign_end = orig_source.id in self.benign_sco_ids or orig_target.id in self.benign_sco_ids
            role_end = orig_source.id in self._role_sco_ids or orig_target.id in self._role_sco_ids
            dropped = ("benign_observable" if benign_end
                       else "role_observable" if role_end else "no_indicator")
            return _RowEdge(dropped=dropped,
                            info={"source_ref": orig_source.id, "target_ref": orig_target.id})
        if source.id == target.id:
            return _RowEdge(dropped="self_loop", info={"stix_ref": source.id})
        if source.id != orig_source.id:
            changes.append({"kind": "reroute", "end": "source",
                            "from": orig_source.id, "to": source.id})
        if target.id != orig_target.id:
            changes.append({"kind": "reroute", "end": "target",
                            "from": orig_target.id, "to": target.id})

        # Apply relationship policy (may override the inferred verb)
        if self._pol_index:
            before = rel_type
            rel_type = _apply_policy(rel_type, source, target, self._pol_index)
            if rel_type != before:
                changes.append({"kind": "verb", "from": before, "to": rel_type,
                                "reason": "policy_pin"})

        # STIX 2.1 best-practice: if the verb is not a *suggested* relationship
        # for this (source-type → target-type) pair, fall back to the universal
        # 'related-to' so the bundle stays within the spec's relationship model.
        if not rel_is_allowed(getattr(source, "type", ""), rel_type, getattr(target, "type", "")):
            changes.append({"kind": "verb", "from": rel_type, "to": "related-to",
                            "reason": "not_suggested"})
            rel_type = "related-to"

        return _RowEdge(source, rel_type, target, changes)

    def _forbidden_triples(self, refused, shipping) -> dict[tuple[str, str, str], str]:
        """The triples the `refused` rows resolve to, a rejection outranking a
        hold on one triple, with the reverse of each whose verb names no
        direction.  A triple a row of `shipping` also names is not refused:
        that row says it, and no row's decision outranks another's (the job
        store can hold two rows with one triple).  Both are resolved
        `targeted`, so a row whose end only the targeted lists name lets the
        product build it."""
        forbidden: dict[tuple[str, str, str], str] = {}
        for row in refused:
            edge = self._resolve_row(row, targeted=True)
            if edge.dropped is None:
                key = (edge.source.id, edge.rel_type, edge.target.id)
                if forbidden.get(key) != REJECTED_BY_ANALYST:
                    forbidden[key] = row.reason
        if forbidden:
            forbidden = both_directions(forbidden)
            for row in shipping:
                edge = self._resolve_row(row, targeted=True)
                if edge.dropped is None:
                    forbidden.pop((edge.source.id, edge.rel_type, edge.target.id), None)
        return forbidden


    def _row_edge_of(self, rel) -> _RowEdge:
        # A `targets` row may name a country or sector that only the targeted
        # lists put in the bundle, as the targets product does (issue #383).
        return self._resolve_row(rel, targeted=rel.relationship_type.strip().lower() == "targets")


    def _hold_generic_rows(self) -> dict[int, _RowEdge]:
        """The rows of `generic_review` that end as a `related-to` nobody decided (ADR-0146).
        A row whose triple a decided row also names is no news: it merges into that one."""
        if self.generic_review is None:
            return {}
        generic: dict[int, _RowEdge] = {}
        decided: set[tuple[str, str, str]] = set()
        for i, rel in enumerate(self.llm_result.relationships):
            edge = self._row_edge_of(rel)
            if edge.dropped is not None or edge.rel_type != GENERIC_VERB:
                continue
            if i in self.generic_review.decided or _policy_pins(edge.source, edge.target, self._pol_index):
                decided.add((edge.source.id, edge.rel_type, edge.target.id))
            else:
                generic[i] = edge
        held = {i: e for i, e in generic.items() if (e.source.id, e.rel_type, e.target.id) not in decided}
        self.generic_review.held = {i: HELD_REASONS[origin_of(e.changes)] for i, e in held.items()}
        return held


    def _refused_by_review(self, src, verb: str, tgt, origin: str,
                                 forbidden: dict[tuple[str, str, str], str], **info: Any) -> bool:
        """True when the edge `_add_relationship` would build from these (the
        policy's pin applied) is a `forbidden` triple the bundle does not
        already have.  The ledger lists it under `refused` with `origin`."""
        if not forbidden:
            return False
        key = _pin_edge_key(src, _apply_policy(verb, src, tgt, self._pol_index), tgt)
        if key is None or key not in forbidden or key in self.seen_rel_keys:
            return False
        self.led.refused_edge(key[0], key[1], key[2], origin=origin, reason=forbidden[key], **info)
        return True


    def _association_refused(self, sco, indicator, malware, assoc) -> bool:
        """True when the `indicates` edge an IoC association would build from
        `indicator`, the Indicator of `sco`, is the triple of a row that does
        not ship (ADR-0013, amendment 2026-10-26).  `_forbidden` is computed
        after the Indicators, since a row naming an observable resolves through
        its Indicator; this runs while they are being built.  Only a row with
        `sco` among an end's candidates can land on its Indicator, and its
        Indicator exists now, so those rows resolve here as they will there."""
        sco_id = getattr(sco, "id", None)
        if not self.refused_relationships or sco_id is None:
            return False

        def names_it(row) -> bool:
            return any(_field(obj, "id") == sco_id
                       for value in (row.source_value, row.target_value)
                       for obj in self.candidates(value).values())

        refused = [row for row in self.refused_relationships if names_it(row)]
        if not refused:
            return False
        forbidden = self._forbidden_triples(refused, (r for r in self.llm_result.relationships if names_it(r)))
        return self._refused_by_review(indicator, "indicates", malware, "ioc_association", forbidden,
                                       ioc_value=assoc.ioc_value, malware_name=assoc.malware_name)

    def _indicator_sdos(self) -> None:
        # --- Indicator SDOs for IoCs linked to malware ---
        # Each ioc_association becomes: Indicator (pattern) --indicates--> Malware
        self.seen_indicators = set()

        # sco.id -> its Indicator, for _route_observables_through_indicators below
        # (ADR-0041). Populated directly at each Indicator's creation, below --
        # NOT by re-deriving it later from name_to_stix's f"indicator:{key}" /
        # {key} prefix pairing, which silently picks the wrong SCO whenever an
        # IOC value and some other entity name normalize to the same lowercase
        # key.
        self.sco_id_to_indicator = {}
        # indicator id -> its Indicator.  Two observables whose patterns are the same
        # share one Indicator, not two objects with one id (#365).
        self.indicators_by_id = {}
        # Date the Report and IoC Indicators together, even across midnight UTC.
        self.build_time = datetime.now(timezone.utc)
        self.anchor_data = _anchor_data(self.document_anchor)
        self.publication_time, self.publication_basis, self.published_reason = _publication_time(
            self.anchor_data, self.build_time)
        # Observables shipped without an Indicator because the report names them
        # without accusing them (pipeline/benign.py, audit B 8.1.7).
        self.benign_sco_ids = set()
        # The IoC as the report spells it, by value-index key: an association's
        # pattern is built on it, as the loop below and verify_ioc_coverage build theirs.
        # A URL is keyed by its `_url_key` form so case-distinct paths stay distinct (#1263).
        self.ioc_value_by_key = {}
        folded_spellings: dict[str, str] = {}
        for entity in self.raw_entities:
            if entity.entity_type in _OBSERVABLE_IOC_TYPES:
                key = _value_index_key(entity)
                self.ioc_value_by_key.setdefault(key, entity.value)
                folded = entity.value.lower()
                if folded != key:
                    folded_spellings.setdefault(folded, entity.value)
        # #1263: the folded spelling is a fallback only — registered after every
        # case-distinct key, so /Path and /path each keep their own spelling.
        for folded, spelling in folded_spellings.items():
            self.ioc_value_by_key.setdefault(folded, spelling)

        if not self.indicators:
            for _, sco in self.entity_scos:
                self.led.annotate(_field(sco, "id"), no_indicator="out_of_scope")

    def _association_indicators(self) -> None:
        for assoc in (self.llm_result.ioc_associations if self.indicators else ()):
            if not assoc.ioc_value or not assoc.malware_name:
                continue
            # #1263: resolve by the URL form when the value is a URI (path case
            # kept), so /Path and /path reach their own SCO; a spelling whose case
            # no entity carries falls back to the case-folded key, as before.
            ioc_key = _url_value_key(assoc.ioc_value)
            sco = self.value_to_sco.get(ioc_key)
            if sco is None and ioc_key != assoc.ioc_value.lower():
                ioc_key = assoc.ioc_value.lower()
                sco = self.value_to_sco.get(ioc_key)
            literal = self.literal_candidates(assoc.ioc_value)
            literal_value = None
            if literal:
                # The literal artifact the name denotes, by the rule relationships use.
                # Its Indicator is keyed by its own id, so two spellings never share one.
                sco = next(iter(literal.values())) if len(literal) == 1 else None
                if sco is not None:
                    ioc_key = f"literal:{_field(sco, 'id')}"
                    literal_value = _object_name(sco)
            elif _field(sco, "id") in self.literal_ids:
                sco = None
            if not sco and not self.candidates(assoc.ioc_value):
                self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="ioc_not_in_bundle",
                                input="ioc_association", malware_name=assoc.malware_name)
                continue

            # The field is "the malware family this IoC belongs to": the malware of
            # that name when there is one.  Else the object the name stands for; when
            # it stands for several (an actor and a tool, say), the one an Indicator
            # can indicate, if only one can be.
            malware_key = assoc.malware_name.lower()
            malware = self.name_to_stix.of_type(malware_key, "malware")
            if malware is None:
                cands = self.name_to_stix.candidates(malware_key)
                if len(cands) > 1:
                    cands_ok = {t: o for t, o in cands.items() if rel_is_allowed("indicator", "indicates", t)}
                    if len(cands_ok) != 1:
                        self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="ambiguous_name",
                                        input="ioc_association", malware_name=assoc.malware_name,
                                        candidates=sorted(o.id for o in cands.values()))
                        continue
                    cands = cands_ok
                malware = next(iter(cands.values()), None)
            if not malware:
                self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="malware_not_in_bundle",
                                input="ioc_association", malware_name=assoc.malware_name)
                continue
            if not sco:
                # The value names an object that is not an observable (a CVE, a
                # country): no pattern can be built on it.
                self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="no_pattern",
                                input="ioc_association", malware_name=assoc.malware_name)
                continue

            if ioc_key in self.seen_indicators:
                # Indicator already created for this IoC — just add another indicates rel if needed
                existing_indicator = self.name_to_stix.of_type(f"indicator:{ioc_key}", "indicator")
                if existing_indicator and not self._association_refused(sco, existing_indicator,
                                                                        malware, assoc):
                    rel = _add_relationship(
                        self.stix_objects, existing_indicator, "indicates", malware,
                        confidence=0.8, pol_index=self._pol_index, seen=self.seen_rel_keys,
                        custom=_association_evidence(assoc), ledger=self.led, downgrades=self._downgrades,
                    )
                    if rel is not None:
                        self.led.object(rel, "ioc_association", ioc_value=assoc.ioc_value,
                                        malware_name=assoc.malware_name, basis=assoc.evidence_basis,
                                        evidence_line=assoc.evidence_line)
                continue

            # #958 item 4: the figure origin is visible on the SCO's ledger entry on
            # every path — benign, held by role, or indicated here.  `literal_…`
            # only holds command lines and mutexes, so fall back to the value's
            # own entity, exactly as `_role_of` does.
            fig_entity = (self.literal_entity_by_id.get(str(_field(sco, "id")))
                          or self._entity_by_value.get(ioc_key))
            figs = self._figure_origins(fig_entity)
            if figs:
                self.led.annotate(_field(sco, "id"), figures=figs)

            why = _benign(sco)
            if why:
                self.benign_sco_ids.add(str(_field(sco, "id")))
                self.led.annotate(_field(sco, "id"), no_indicator="benign", benign=why)
                self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="benign", benign=why,
                                input="ioc_association", malware_name=assoc.malware_name)
                continue

            # #958: the lists had their say; now the report's own words — a value
            # cited as the victim's, sinkholed, or a reference link gets no Indicator.
            role_decision = self._role_of(sco, ioc_key, fig_entity)
            if role_decision is not None and role_decision.role != ROLE_MALICIOUS:
                self._hold_by_role(sco, role_decision, assoc.ioc_value,
                                   input="ioc_association", malware_name=assoc.malware_name,
                                   figures=figs)
                continue

            pattern = _build_stix_pattern(literal_value or self.ioc_value_by_key.get(ioc_key, assoc.ioc_value), sco)
            if not pattern:
                self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="no_pattern",
                                input="ioc_association", malware_name=assoc.malware_name)
                continue

            try:
                indicator_id = stix_ids.indicator_id(pattern)
                if indicator_id in self.indicators_by_id:
                    # #778: another spelling of the same pattern (HKLM\... and
                    # HKEY_LOCAL_MACHINE\...) already made this Indicator: one object
                    # per id, and the malware edge is added only if it is not there.
                    indicator = self.indicators_by_id[indicator_id]
                    self.name_to_stix.add(f"indicator:{ioc_key}", indicator)
                    self.seen_indicators.add(ioc_key)
                    self.led.entity(assoc.ioc_value, "indicator", "merged", obj=indicator,
                                    reason="same_observable", malware_name=assoc.malware_name)
                    if hasattr(sco, "id"):
                        _set_sco_indicator(self.sco_id_to_indicator, sco.id, indicator,
                                           _schemeless_url_path(assoc.ioc_value) is not None)
                    if not self._association_refused(sco, indicator, malware, assoc):
                        rel = _add_relationship(
                            self.stix_objects, indicator, "indicates", malware,
                            confidence=0.8, pol_index=self._pol_index, seen=self.seen_rel_keys,
                            custom=_association_evidence(assoc), ledger=self.led, downgrades=self._downgrades,
                        )
                        if rel is not None:
                            self.led.object(rel, "ioc_association", ioc_value=assoc.ioc_value,
                                            malware_name=assoc.malware_name, basis=assoc.evidence_basis,
                                            evidence_line=assoc.evidence_line)
                    # Same as a new Indicator: its SCO is based-on it (a no-op when
                    # the SCO is the one already linked, which the seen set decides).
                    self._based_on(indicator, sco)
                    continue
                indicator = stix2.Indicator(
                    name=f"Malicious IoC: {assoc.ioc_value}",
                    pattern=pattern,
                    pattern_type="stix",
                    valid_from=self.publication_time,
                    indicator_types=["malicious-activity"],
                    id=indicator_id,
                    **_schemeless_url_indicator_props(
                        literal_value or self.ioc_value_by_key.get(ioc_key, assoc.ioc_value), self.report_text,
                        live=self._lazy_report),
                )
                self.stix_objects.append(indicator)
                self.indicators_by_id[indicator_id] = indicator
                self.name_to_stix.add(f"indicator:{ioc_key}", indicator)
                self.seen_indicators.add(ioc_key)
                if hasattr(sco, "id"):
                    _set_sco_indicator(self.sco_id_to_indicator, sco.id, indicator,
                                       _schemeless_url_path(assoc.ioc_value) is not None)
                self.led.object(indicator, "ioc_indicator", ioc_value=assoc.ioc_value,
                                sco_id=getattr(sco, "id", None), valid_from_basis=self.publication_basis)

                # A refused edge leaves the Indicator: the analyst refused the
                # link to this malware, not the IoC, which its own row decides.
                if not self._association_refused(sco, indicator, malware, assoc):
                    rel = _add_relationship(self.stix_objects, indicator, "indicates", malware,
                                            confidence=0.8, pol_index=self._pol_index,
                                            seen=self.seen_rel_keys, custom=_association_evidence(assoc),
                                            ledger=self.led,
                                            downgrades=self._downgrades)
                    if rel is not None:
                        self.led.object(rel, "ioc_association", ioc_value=assoc.ioc_value,
                                        malware_name=assoc.malware_name, basis=assoc.evidence_basis,
                                        evidence_line=assoc.evidence_line)
                self._based_on(indicator, sco)
            except Exception as exc:
                logger.warning(f"[Stage 4] indicator not built for {assoc.ioc_value!r}: "
                               f"{type(exc).__name__}: {exc}")
                self.led.entity(assoc.ioc_value, "indicator", "dropped", reason="build_failed",
                                input="ioc_association", malware_name=assoc.malware_name,
                                error=f"{type(exc).__name__}: {exc}")

    def _ioc_and_rule_indicators(self) -> None:
        # --- Indicator SDOs for remaining IoCs (not already covered by ioc_associations) ---
        # Research best-practice: every accepted IoC should have a machine-readable pattern
        for entity, sco in (self.entity_scos if self.indicators else ()):
            ioc_key = _value_index_key(entity)
            sco_id = str(_field(sco, "id"))
            # #1006: a host+path without a scheme shares its host's domain-name SCO, so
            # the SCO's id is already taken — by the domain's own Indicator, which keeps
            # the routing; this entity still gets its LIKE Indicator below.
            schemeless = entity.entity_type == EntityType.URL and _schemeless_url_path(entity.value) is not None
            if sco_id in self.benign_sco_ids or sco_id in self._role_sco_ids:
                continue  # benign, or its role (#958) holds the indicator back
            if sco_id in self.sco_id_to_indicator and not schemeless:
                continue  # this observable already has an indicator
            # #958 item 4: annotate the figure origin before the benign check, so a
            # value the vision model transcribed shows it however the SCO is held.
            figs = self._figure_origins(entity)
            if figs:
                self.led.annotate(_field(sco, "id"), figures=figs)
            why = _benign(sco)
            if why:
                self.benign_sco_ids.add(str(_field(sco, "id")))
                self.led.annotate(_field(sco, "id"), no_indicator="benign", benign=why)
                continue
            role_decision = self._role_of(sco, ioc_key, entity)
            if role_decision is not None and role_decision.role != ROLE_MALICIOUS:
                self._hold_by_role(sco, role_decision, figures=figs)
                continue
            pattern = _build_stix_pattern(entity.value, sco)
            if not pattern:
                self.led.annotate(_field(sco, "id"), no_indicator="no_pattern")
                continue
            try:
                indicator_id = stix_ids.indicator_id(pattern)
                if indicator_id in self.indicators_by_id:
                    # #365: the same pattern is already an Indicator (another observable
                    # of the same value and protocol).  One object per id: this observable
                    # is based on it, as the first one was.
                    indicator = self.indicators_by_id[indicator_id]
                    self.name_to_stix.add(f"indicator:{ioc_key}", indicator)
                    self.seen_indicators.add(ioc_key)
                    _set_sco_indicator(self.sco_id_to_indicator, sco_id, indicator, schemeless)
                    self.led.annotate(sco_id, shared_indicator=indicator_id)
                    self._based_on(indicator, sco)
                    continue
                indicator = stix2.Indicator(
                    name=f"Indicator: {entity.value}",
                    pattern=pattern,
                    pattern_type="stix",
                    valid_from=self.publication_time,
                    indicator_types=["malicious-activity"],
                    id=indicator_id,
                    **_schemeless_url_indicator_props(entity.value, self.report_text,
                                                      written=entity.written,
                                                      evidence_text=entity.evidence_text,
                                                      live=self._lazy_report),
                )
                self.stix_objects.append(indicator)
                self.indicators_by_id[indicator_id] = indicator
                self.name_to_stix.add(f"indicator:{ioc_key}", indicator)
                self.seen_indicators.add(ioc_key)
                _set_sco_indicator(self.sco_id_to_indicator, sco_id, indicator, schemeless)
                self.led.object(indicator, "ioc_indicator", ioc_value=entity.value, sco_id=_field(sco, "id"),
                                valid_from_basis=self.publication_basis)
                self._based_on(indicator, sco)
            except Exception as exc:
                logger.warning(f"[Stage 4] indicator not built for {entity.value!r}: "
                               f"{type(exc).__name__}: {exc}")
                self.led.entity(entity.value, "indicator", "dropped", reason="build_failed",
                                input=entity.entity_type.value, sco_id=_field(sco, "id"),
                                error=f"{type(exc).__name__}: {exc}")

        # --- Indicator SDOs for detection rules embedded verbatim in the report (ADR-0042) ---
        seen_embedded_rule_ids: set[str] = set()

        # At most _MAX_EMBEDDED_RULES quoted rules are read, all formats together: each
        # check runs a parser on report text.  A rule beyond the bound is not exported.
        _yara_rules = [r for r in split_rules(self.report_text) if not r.is_private]
        _net_rules = _find_embedded_net_rules(self.report_text)
        _unchecked = max(0, len(_yara_rules) - _MAX_EMBEDDED_RULES)
        _yara_rules = _yara_rules[:_MAX_EMBEDDED_RULES]
        _budget = _MAX_EMBEDDED_RULES - len(_yara_rules)
        _unchecked += max(0, len(_net_rules) - _budget)
        _net_rules = _net_rules[:_budget]
        _sigma_rules, _sigma_skipped = _scan_embedded_sigma_rules(self.report_text, limit=_budget - len(_net_rules))
        _unchecked += sum(1 for _, _reason in _sigma_skipped if _reason == _RULE_LIMIT)
        _sigma_skipped = [s for s in _sigma_skipped if s[1] != _RULE_LIMIT]
        if _unchecked:
            logger.warning(f"[Stage 4] {_unchecked} quoted detection rules beyond the bounds were not "
                           "checked and are not exported")
            self.led.entity(f"{_unchecked} quoted detection rules", "indicator", "dropped", reason=_RULE_LIMIT)
        if not self.indicators:
            # ADR-0117: a rule the report quotes and the bundle does not carry is said, with why.
            for _ptype, _title in (
                *(("yara", r.name) for r in _yara_rules),
                *((t, title) for t, _, title in _net_rules),
                *(("sigma", str(doc.get("title", ""))) for _, doc in _sigma_rules),
            ):
                self.led.entity(_title, "indicator", "dropped", reason="out_of_scope", pattern_type=_ptype)
            _yara_rules, _net_rules, _sigma_rules, _sigma_skipped = [], [], [], []

        # A rule that does not compile is left out (ADR-0067): OpenCTI refuses the
        # Indicator, then every edge to it.  The layout's damage is repaired first.
        for _rule in _yara_rules:
            _prepared = prepare_embedded_rule(_rule.body, _rule.imports)
            if _prepared.status in (DOES_NOT_COMPILE, TOO_LARGE):
                self.led.left_out(stix_ids.indicator_id(_prepared.pattern), "object",
                                  TOO_LARGE if _prepared.status == TOO_LARGE else "rule_does_not_compile",
                                  name=f"Yara rule: {_rule.name}",
                                  error=_prepared.error, **_prepared.ledger_info())
                continue
            _add_embedded_rule_indicator(
                self.stix_objects, self.name_to_stix, seen_embedded_rule_ids,
                pattern_type="yara", pattern=_prepared.pattern, title=_rule.name,
                llm_result=self.llm_result, pol_index=self._pol_index, seen_rel_keys=self.seen_rel_keys,
                valid_from=self.publication_time, valid_from_basis=self.publication_basis,
                ledger=self.led, ledger_info=_prepared.ledger_info(),
            )

        # The same gate for the other formats, with OpenCTI's own parsers (ADR-0070).
        for _ptype, _pattern, _title in _net_rules:
            _ptype, _status, _error, _retyped = net_rule_dialect(_ptype, _pattern)
            if _status == PATTERN_REFUSED:
                self.led.left_out(stix_ids.indicator_id(_pattern), "object", "rule_does_not_parse",
                                  name=f"{_ptype.capitalize()} rule: {_title}", error=_error)
                continue
            _add_embedded_rule_indicator(
                self.stix_objects, self.name_to_stix, seen_embedded_rule_ids,
                pattern_type=_ptype, pattern=_pattern, title=_title,
                llm_result=self.llm_result, pol_index=self._pol_index, seen_rel_keys=self.seen_rel_keys,
                valid_from=self.publication_time, valid_from_basis=self.publication_basis,
                ledger=self.led, ledger_info=pattern_ledger_info(_status, _retyped),
            )

        for _title, _reason in _sigma_skipped:
            # A rule the report states and the bundle does not carry: said, with why (#997).
            self.led.entity(_title, "indicator", "dropped", reason=_reason, pattern_type="sigma")
        for _yaml_text, _doc in _sigma_rules:
            _status, _error = check_pattern("sigma", _yaml_text)
            if _status == PATTERN_REFUSED:
                self.led.left_out(stix_ids.indicator_id(_yaml_text), "object", "rule_does_not_parse",
                                  name=f"Sigma rule: {_doc.get('title', '')}", error=_error)
                continue
            _add_embedded_rule_indicator(
                self.stix_objects, self.name_to_stix, seen_embedded_rule_ids,
                pattern_type="sigma", pattern=_yaml_text, title=str(_doc.get("title", "")),
                llm_result=self.llm_result, pol_index=self._pol_index, seen_rel_keys=self.seen_rel_keys,
                valid_from=self.publication_time, valid_from_basis=self.publication_basis,
                ledger=self.led, ledger_info=pattern_ledger_info(_status),
            )

    def _existing_rel_id(self, key: tuple) -> str | None:
        for o in reversed(self.stix_objects):
            if _field(o, "type") == "relationship" and (
                o.source_ref, o.relationship_type, o.target_ref
            ) == key:
                return o.id
        return None

    def _is_denial(self, stix_id: str) -> bool:
        return any(denies(o) for o in self.stix_objects if _field(o, "id") == stix_id)

    def _product_edge(self, actor_name: str, actor, tgt, target_name: str) -> None:
        if self._refused_by_review(actor, "targets", tgt, "targeted_location", self._forbidden,
                                   actor=actor_name, target=target_name):
            return
        if not self._single_actor:
            self._pending_product.append((actor_name, actor, tgt, target_name))
            return
        rel = _add_relationship(self.stix_objects, actor, "targets", tgt,
                                pol_index=self._pol_index, seen=self.seen_rel_keys,
                                custom=_EV_REPORTED, ledger=self.led, downgrades=self._downgrades)
        if rel is not None:
            self.led.object(rel, "targeted_location", actor=actor_name, target=target_name)

    def _relationship_landings(self) -> None:
        # --- Relationship rows: where each one lands ---
        # These are the job store's relationship rows.  Each one's fate — the SRO it
        # became and what was rewritten on the way, the edge it duplicates, or why
        # it is not in the bundle — goes to the ledger (ADR-0061): the review graph
        # draws the rows, and must be able to say which of them ship as drawn.


        # A rejected relationship stays rejected, and a held one waits for its
        # analyst (ADR-0013, amendment 2026-10-26): each row that does not ship is
        # resolved as if it did, and none of the builders that have no row of
        # their own — an IoC association (checked in its loop, above), the targets
        # product, a pinned rule, graph completion — builds its triple, nor the
        # reverse of one whose verb names no direction.
        self._held_rows = self._hold_generic_rows()
        self._forbidden = self._forbidden_triples(
            [*(self.refused_relationships or ()),
             *(RefusedRelationship(r.source_value, r.relationship_type, r.target_value, HELD_FOR_REVIEW)
               for i, r in enumerate(self.llm_result.relationships) if i in self._held_rows)],
            [r for i, r in enumerate(self.llm_result.relationships) if i not in self._held_rows])

        # --- Targets SROs: the report's only threat actor → targets → locations and sectors ---
        # The LLM's lists say what the report targets, not which actor targets it,
        # so the actor × target product is built only when the report names one
        # actor (origin "targeted_location", ADR-0061).  With two or more distinct
        # actors it would be an attribution by co-mention: nothing is built here.
        # The pairs wait in `_pending_product` until Stage 4b has merged the
        # aliases, since two spellings of one actor are one actor (resolved below,
        # after graph completion).  A `targets` row the report states still ships,
        # whatever the number of actors.
        # ADR-0142: the actor may ship as an intrusion-set (G… group), not only a
        # threat-actor — the product reads the object under either type.
        _actors = [(name, obj) for name in self.llm_result.threat_actors
                   if (obj := (self.name_to_stix.of_type(name.lower(), "threat-actor")
                               or self.name_to_stix.of_type(name.lower(), "intrusion-set")))]
        self._single_actor = len({_field(obj, "id") for _, obj in _actors}) == 1
        self._pending_product = []


        for actor_name, actor in _actors:
            for country in self.llm_result.targeted_countries:
                location = self.name_to_stix.of_type(f"location:{country.lower()}", "location")
                if location:
                    self._product_edge(actor_name, actor, location, country)
            for sector in self.llm_result.targeted_sectors:
                identity = self.name_to_stix.of_type(f"identity:{sector.lower()}", "identity")
                if identity:
                    self._product_edge(actor_name, actor, identity, sector)

    def _sros(self) -> None:
        # --- SROs — semantic relationships (deduplicated, spec-validated) ---
        # Reuses the shared seen_rel_keys set so a semantic edge that duplicates a
        # targets/indicates edge created above is also collapsed.
        # The denials come last, and the doubtful claims after the sure ones, so the
        # row that ships for a triple is already there, whatever their order (ADR-0156).
        _row_claims: dict[tuple, tuple[bool, int]] = {}      # triple -> (denied, doubt) of the row that ships for it
        for _row, rel in sorted(enumerate(self.llm_result.relationships),
                                key=lambda item: (_denied(item[1]), _row_doubt(item[1]))):
            if _row in self._held_rows and self.generic_review is not None:
                _held = self._held_rows[_row]
                self.led.relationship(rel, "dropped", reason=HELD_FOR_REVIEW, detail=self.generic_review.held[_row],
                                      source_ref=_held.source.id, target_ref=_held.target.id, changes=_held.changes)
                continue
            row_edge = self._row_edge_of(rel)
            if row_edge.dropped is not None:
                self.led.relationship(rel, "dropped", reason=row_edge.dropped, **row_edge.info)
                continue
            source, rel_type, target = row_edge.source, row_edge.rel_type, row_edge.target
            changes = row_edge.changes
            rel_key = (source.id, rel_type, target.id)
            # #963 — this row ships as related-to because its verb is not suggested for
            # the pair: count it once, by (source type, asked verb, target type).
            for _ch in changes:
                if _ch.get("reason") == "not_suggested":
                    self._note_downgrade(getattr(source, "type", ""), str(_ch.get("from", rel_type)),
                                         getattr(target, "type", ""))
                    break

            try:
                # Evidence label has no native STIX 2.1 field — carry it as a custom
                # property (x_ prefix is spec-legal; requires allow_custom=True).
                _label = getattr(rel, "evidence_label", "reported")
                _label = getattr(_label, "value", _label)  # EvidenceLabel enum → str
                # ADR-0134 (#934): an LLM edge not stated in a cited sentence never
                # reaches the auto-accept tier — cap it fail-closed (0.89).
                _evidence = getattr(rel, "evidence_text", None)
                _mode = "stated" if _evidence and str(_evidence).strip() else None
                _rel_kwargs: dict = dict(
                    relationship_type=rel_type,
                    source_ref=source.id,
                    target_ref=target.id,
                    confidence=max(0, min(100, round(cap_confidence(rel.confidence, _mode) * 100))),
                    allow_custom=True,
                    x_evidence_label=str(_label),
                )
                # ADR-0119 (#954): the assertion status of the claim, as four short
                # whitelisted strings.  The founding word and the named party stay
                # in x_evidence_text and in the DB row (capped), not as extra STIX
                # properties.  A denied relationship ships with polarity "denied".
                _assertion = getattr(rel, "assertion", None)
                if _assertion is not None:
                    _rel_kwargs.update(
                        x_assertion_polarity=str(getattr(_assertion.polarity, "value", _assertion.polarity)),
                        x_assertion_modality=str(getattr(_assertion.modality, "value", _assertion.modality)),
                        x_assertion_epoch=str(getattr(_assertion.epoch, "value", _assertion.epoch)),
                        x_assertion_source=str(getattr(_assertion.source, "value", _assertion.source)),
                    )
                # The verbatim quote the LLM copied to support the claim goes in
                # `x_evidence_text`, the key Stage 4b uses for its long-distance links.
                # `description` is not set here: every SRO gets one when the bundle
                # is stamped, and it quotes this sentence (ADR-0093).
                if getattr(rel, "evidence_text", None):
                    _rel_kwargs["x_evidence_text"] = rel.evidence_text
                # #1268 (#951 chain): the resolved coreference chain of the quote,
                # emitted as `x_coref_chain` — the key pipeline/edge_justification.py
                # reads to justify the anaphors of the quoted sentence.
                _chain = _coref_chain_prop(rel)
                if _chain:
                    _rel_kwargs["x_coref_chain"] = _chain
                # start_time / stop_time and x_temporal_assertions are set after
                # the loop, from the union of every row on this edge (ADR-0063).
                relationship = stix2.Relationship(**_rel_kwargs)
            except Exception as exc:
                self.led.relationship(rel, "dropped", reason="invalid", detail=str(exc)[:200],
                                      source_ref=source.id, target_ref=target.id)
                continue

            _row_times = list(getattr(rel, "times", None) or [])
            _existing_id = self._existing_rel_id(rel_key) if rel_key in self.seen_rel_keys else None
            if rel_key in self.seen_rel_keys and _existing_id is None:
                # #1238: the triple is marked seen but no SRO in the bundle carries
                # it -- a builder's stix2.Relationship call failed after the key was
                # added to `seen`.  This row duplicates nothing: it is emitted
                # normally below, never "merged" into a null stix_id.
                logger.warning(f"[Stage 4] seen triple {rel_key} has no SRO in the bundle; "
                               f"emitting this row instead of merging into None")
            _shipped = _row_claims.get(rel_key) if _existing_id is not None else None
            if (_existing_id is not None and _denied(rel) and not self._is_denial(_existing_id)
                    and (_shipped is not None
                         or self.led.objects.get(_existing_id, {}).get("origin") != "targeted_location")):
                # ADR-0156: the bundle states this relationship.  A denial of it is
                # not a copy: it gives the edge neither its dates nor its quote.
                self.led.relationship(rel, "dropped", reason=OPPOSITE_POLARITY, source_ref=source.id,
                                      target_ref=target.id)
                continue
            if _shipped is not None and _row_doubt(rel) > _shipped[1]:
                # The same for "may use" beside "uses": the sure claim keeps its own dates.
                self.led.relationship(rel, "dropped", reason=WEAKER_ASSERTION, source_ref=source.id,
                                      target_ref=target.id)
                continue
            _row_claims.setdefault(rel_key, (_denied(rel), _row_doubt(rel)))
            if self.generic_review is not None:
                self.generic_review.shipped.add(_row)
            if _existing_id is not None:
                # A duplicate (source, type, target) triple -- normally just noise
                # (two chunks reporting the same edge), but can also be two DB rows
                # for the same relationship left behind by a reclaimed job (see
                # _finalize_job / _current_owner in api/worker.py).  The first SRO
                # stays; this row's dates join it (ADR-0063 §6) instead of the
                # copy that carried dates replacing the one that did not.
                existing_id = _existing_id
                entry = self.led.relationship(rel, "merged", stix_id=existing_id, merged_with=existing_id,
                                              final_type=rel_type, source_ref=source.id,
                                              target_ref=target.id, changes=changes)
                # The exception to "the first stays": an edge the targets product
                # built from the lists has no quote and the product's confidence, so
                # this row's quote and confidence replace it under the same id, at
                # the same place in the bundle; the edge then has this row's origin
                # (issue #383).
                if (existing_id is not None
                        and self.led.objects.get(existing_id, {}).get("origin") == "targeted_location"):
                    existing_idx = next((i for i in range(len(self.stix_objects) - 1, -1, -1)
                                         if getattr(self.stix_objects[i], "id", None) == existing_id), None)
                    if existing_idx is not None:
                        self.stix_objects[existing_idx] = stix2.Relationship(**{**_rel_kwargs, "id": existing_id})
                        # The ledger keeps the replaced origin under its own key: `changes`
                        # is the Graph page's sign of a rewrite, and this is not one.
                        self.led.objects.pop(existing_id)
                        self.led.object(self.stix_objects[existing_idx], ORIGIN_EXTRACTED,
                                        replaces="targeted_location")
                if _row_times:
                    state = self._time_state.get(rel_key)
                    if state is None:
                        idx = next((i for i in range(len(self.stix_objects) - 1, -1, -1)
                                    if getattr(self.stix_objects[i], "id", None) == existing_id), None)
                        state = self._time_state[rel_key] = {"idx": idx, "times": [], "entries": []}
                    state["times"] = merge_times(state["times"], _row_times)
                    state["entries"].append((entry, _row_times))
                continue

            self.seen_rel_keys.add(rel_key)
            if _row_times:
                self._time_state[rel_key] = {"idx": len(self.stix_objects), "times": merge_times([], _row_times),
                                             "entries": []}
            self.stix_objects.append(relationship)
            self.led.object(relationship, ORIGIN_EXTRACTED)
            entry = self.led.relationship(rel, "emitted", stix_id=relationship.id, final_type=rel_type,
                                          source_ref=source.id, target_ref=target.id, changes=changes)
            if _row_times:
                self._time_state[rel_key]["entries"].append((entry, _row_times))

    def _sro_dates_and_pins(self) -> None:
        # --- Relationship dates (ADR-0063 §7) ---
        # Each edge's assertions go on the SRO; the native bounds only where the
        # policy's mode allows; every decision to the ledger row it came from.
        _mode = export_mode(self.relationship_policy)
        for _state in self._time_state.values():
            _idx = _state["idx"]
            if _idx is None or not _state["times"]:
                continue
            _plan = export_plan(_state["times"], _mode)
            try:
                self.stix_objects[_idx] = _with_temporal(self.stix_objects[_idx], _plan)
            except Exception as exc:   # a date must never cost the edge
                logger.warning(f"[Stage 4] relationship dates not applied: {exc}")
                continue
            # Beside `changes`, not in it: the Graph page reads any change as a
            # rewrite of the row (ADR-0061), and a withheld date rewrites nothing.
            _by_identity = {temporal_identity(a): d
                            for a, d in zip(_state["times"], _plan.decisions, strict=True)}
            for _entry, _own in _state["entries"]:
                for a in _own:
                    decision = _by_identity.get(temporal_identity(a))
                    if decision is not None:
                        _entry.setdefault("times", []).append(decision)

        # --- Policy-forced relationships (enforce mode, "pin" rules) ---
        # Budget is split across rules by max-min fair share, not first-come-first-
        # served: see _materialise_pinned_edges and ADR-0026.
        self._pin_stats = _materialise_pinned_edges(
            self.stix_objects, self.relationship_policy, self.seen_rel_keys, self.report_text,
            sco_id_to_indicator=self.sco_id_to_indicator, forbidden=self._forbidden, ledger=self.led,
            downgrades=self._downgrades,
        )
        for _r in self._pin_stats.refused:
            self.led.refused_edge(_r["source_ref"], _r["relationship_type"], _r["target_ref"],
                                  origin="policy_pin", reason=_r["reason"], rule=_r["rule"])

        # --- Artifact SCO for the source document (ADR-0043) ---
        # Represents the original ingested file (PDF, DOCX, …) as a STIX 2.1
        # artifact object (§4.4), embedding its content so the bundle is
        # self-contained. Gated on source_bytes, not source_hash: STIX 2.1
        # requires exactly one of payload_bin/url on an Artifact, so a hash alone
        # (the previous behaviour) can never produce a valid object —
        # stix2.Artifact(hashes=...) raises MutuallyExclusivePropertiesError,
        # which the try/except below used to swallow silently on every job.
        # The source's MIME type, for the artifact and for the file the Report attaches.
        suffix = ("." + self.original_filename.rsplit(".", 1)[-1].lower()) if "." in self.original_filename else ""
        self.source_mime = _MIME_TYPES.get(suffix, "application/octet-stream")
        artifact_obj = None
        if self.source_bytes:
            try:
                artifact_kwargs: dict = {
                    "mime_type": self.source_mime,
                    "payload_bin": base64.b64encode(self.source_bytes).decode("ascii"),
                }
                if self.source_hash:
                    artifact_kwargs["hashes"] = {"SHA-256": self.source_hash}
                artifact_obj = stix2.Artifact(**artifact_kwargs)
                self.stix_objects.append(artifact_obj)
                self.led.object(artifact_obj, "source_artifact")
            except Exception as exc:
                # The bundle is then not self-contained: say so (ADR-0043, ADR-0061).
                logger.warning(f"[Stage 4] source file not embedded: {self.original_filename!r}: "
                               f"{type(exc).__name__}: {exc}")
                self.led.entity(self.original_filename, "artifact", "dropped", reason="build_failed",
                                input="source_artifact", error=f"{type(exc).__name__}: {exc}")
                artifact_obj = None

        # --- Graph completion (Stage 4b) — alias merge + inferred edges ---
        # Runs here, before the Report SDO wraps object_refs and before provenance
        # stamping, so any edges it adds are stamped like every other object.  The
        # ones the report does not state (MITRE's, and those composed from two
        # others) ship in the bundle but stay out of the Report's object_refs:
        # OpenCTI would otherwise file them as contained in this report (audit
        # B 8.4.2, 8.4.3).  MITRE's reference edges ship only when the policy's
        # completion.reference is on (default off since #666/ADR-0106); when off
        # they are withheld to the ledger as candidates for Review, so no export
        # path carries them.  Append-only + spec-guarded: see
        # stage4b_graph_completion and ADR-0013.  Governed by the policy
        # "completion" block; pinned rules win.
        if self.graph_completion:
            # No engine adds a forbidden triple back (see `_forbidden` above).
            self._completion_stats = complete_graph(
                self.stix_objects,
                policy=self.relationship_policy,
                report_text=self.report_text,
                long_distance_infer=self.long_distance_infer,
                forbidden=self._forbidden,
                generic_links=self.generic_review is None,
            )
        else:
            # Turned off for this run (an ablation, ADR-0059): nothing added.
            self._completion_stats = CompletionStats()
            self._completion_stats.notes.append("graph completion disabled for this run")
        # The alias merge is the one destructive completion step: carry what it
        # absorbed, dropped and rewired into the ledger.
        self.led.apply_alias_merge(self._completion_stats.merged_ids,
                                   self._completion_stats.removed_relationships,
                                   self._completion_stats.remapped_relationships,
                                   self._completion_stats.merged_names)
        self.led.refused_inferences(self._completion_stats.refused)
        # ATT&CK reference edges the policy keeps out of the exported bundle
        # (#666, ADR-0106): candidates in the ledger, for Review to show.
        self.led.withheld_reference_edges(self._completion_stats.reference_withheld)

        # --- Targets product with several actors, after the alias merge ---
        # Two spellings of one actor are one actor once Stage 4b has merged them:
        # count the actors that are left, and build the product when it is one.
        # Otherwise each pair that no edge of the bundle already covers (a row of
        # the report, a pinned rule, graph completion) is listed as ambiguous.
        if self._pending_product:
            _merged = self._completion_stats.merged_ids
            _live = {getattr(o, "id", None): o for o in self.stix_objects}
            _present = {(o["source_ref"], o["relationship_type"], o["target_ref"])
                        for o in self.stix_objects if _field(o, "type") == "relationship"}
            _banned = {(_merged.get(s, s), v, _merged.get(t, t)): why for (s, v, t), why in self._forbidden.items()}
            _pairs = []
            for actor_name, actor, tgt, target_name in self._pending_product:
                actor = _live.get(_merged.get(actor.id, actor.id))
                tgt = _live.get(_merged.get(tgt.id, tgt.id))
                if actor is not None and tgt is not None:
                    _pairs.append((actor_name, actor, tgt, target_name))
            _one_actor = len({actor.id for _, actor, _, _ in _pairs}) == 1
            for actor_name, actor, tgt, target_name in _pairs:
                pair_key = _pin_edge_key(actor, _apply_policy("targets", actor, tgt, self._pol_index), tgt)
                if pair_key is None or pair_key in _present:
                    continue
                if pair_key in _banned:
                    self.led.refused_edge(pair_key[0], pair_key[1], pair_key[2], origin="targeted_location",
                                          reason=_banned[pair_key], actor=actor_name, target=target_name)
                elif not _one_actor:
                    self.led.refused_edge(pair_key[0], pair_key[1], pair_key[2], origin="targeted_location",
                                          reason=AMBIGUOUS_ACTOR, actor=actor_name, target=target_name)
                else:
                    rel = _add_relationship(self.stix_objects, actor, "targets", tgt,
                                            pol_index=self._pol_index, seen=set(_present),
                                            custom=_EV_REPORTED, ledger=self.led, downgrades=self._downgrades)
                    if rel is not None:
                        _present.add(pair_key)
                        self.led.object(rel, "targeted_location", actor=actor_name, target=target_name)

    def _baseline_and_report_sdo(self) -> None:
        # --- Baseline merge (ADR-0090, lot 4) — only with a baseline ---
        # After 4b, so graph completion only ever saw CTIParsor's own objects.
        self.merge = None
        if self.baseline is not None:
            from pipeline.baseline_stix import merge_baseline, reissue_report
            self.merge = merge_baseline(self.stix_objects, self.baseline)
            self.led.apply_baseline_merge(self.merge)
            by_id = {getattr(o, "id", None): o for o in self.stix_objects}
            for oid in sorted(self.merge.kept):
                self.led.baseline_object(by_id[oid], status="matched" if oid in self.merge.stated else "only")
            for oid, (_, gained) in sorted(self.merge.upserted.items()):
                self.led.baseline_upsert(oid, gained)
            # A re-issued relationship (#492) ships as re-issued, and Stage 5 checks it:
            # it is no longer the object validated at intake.
            self.baseline.verbatim.update({
                i: self.merge.upserted[i][0] if i in self.merge.upserted else self.baseline.objects[i]
                for i in self.merge.kept})
            self.baseline.trusted = frozenset(self.merge.kept - self.merge.upserted.keys())

        # --- Report SDO wrapping all objects ---
        # description : the source, the count of each object type and the text, as
        #               Markdown (ADR-0093)
        # x_opencti_files : the source file itself (ADR-0093)
        # external_references : filename + hash for tracing back to the source file
        # With a baseline whose chosen Report is in scope, that Report is re-issued
        # instead (an OpenCTI upsert, ADR-0090 D1) and no CTIParsor Report is built.
        self.reissued_id = None
        if self.stix_objects:
            if self.merge is None:
                in_report = [obj.id for obj in self.stix_objects
                             if hasattr(obj, "id") and stated_by_the_report(obj)]
            else:
                in_report = [obj.id for obj in self.stix_objects
                             if hasattr(obj, "id") and obj.id not in self.merge.kept and stated_by_the_report(obj)]
                in_report += sorted(self.merge.stated)
            # The chosen Report, re-issued below when it is in scope and not excluded.
            chosen = self.baseline.index.scope_report_id if self.merge is not None else None
            if chosen is not None and (chosen not in self.baseline.objects or chosen in self.baseline.excluded):
                chosen = None
            listed = set(self.baseline.objects[chosen].get("object_refs", [])) if chosen is not None else set()
            for obj in self.stix_objects:
                if not hasattr(obj, "id"):
                    continue
                # A kept baseline object the document does not state is outside the
                # Report too, unless the re-issued Report already lists it.
                if not stated_by_the_report(obj) or (self.merge is not None and obj.id in self.merge.kept
                                                     and obj.id not in self.merge.stated and obj.id not in listed):
                    self.led.outside_report(obj)
            report_core = {
                "name":         self.report_name,
                "published":    self.publication_time,
                # The same build time as `published` and the Indicators' valid_from
                # when no source date is usable (one clock reading per build, #978).
                "created":      self.build_time,
                "modified":     self.build_time,
                "report_types": ["threat-report"],
                "object_refs":  in_report,
            }
            report_kwargs = dict(report_core)
            publication = {"published_basis": self.publication_basis}
            if self.published_reason is not None:
                publication["published_reason"] = self.published_reason

            # The source document, as the Report's Markdown description and as the
            # file itself, attached on import (ADR-0093).  The file is the one the
            # artifact embeds; its MIME type is the artifact's.
            _src_pub = _source_published(self.anchor_data)
            files = ([opencti_file(self.original_filename or "source-document", self.source_bytes, self.source_mime)]
                     if self.source_bytes else [])
            report_md = report_description(
                self.report_text, filename=self.original_filename, source_hash=self.source_hash, published=_src_pub,
                counts=Counter(i.split("--", 1)[0] for i in in_report), file_attached=bool(files),
            )
            if report_md:
                report_kwargs["description"] = report_md
            if files:
                report_kwargs["x_opencti_files"] = files

            ext_refs = []
            source_ref = None
            if self.original_filename:
                ref_kwargs: dict = {
                    "source_name": "original_document",
                    "description": f"Original CTI report: {_markdown_filename(self.original_filename)}",
                }
                if self.source_hash:
                    ref_kwargs["hashes"] = {"SHA-256": self.source_hash}
                ext_refs.append(stix2.ExternalReference(**ref_kwargs))
                source_ref = json.loads(ext_refs[-1].serialize())
            if ext_refs:
                report_kwargs["external_references"] = ext_refs

            # Synthesis accounting (ADR-0026) — what the two edge synthesisers did,
            # carried in the bundle so it survives export.  ADR-0024 made each edge
            # say where it came from; this says what the pass as a whole did, which
            # is the only way to see a rule that produced nothing.
            synthesis = {
                "pin": self._pin_stats.to_dict(),
                "completion": {
                    "aliases_merged":        self._completion_stats.aliases_merged,
                    "reference_added":       self._completion_stats.reference_added,
                    "reference_withheld":    len(self._completion_stats.reference_withheld),
                    "transitive_added":      self._completion_stats.transitive_added,
                    "long_distance_added":   self._completion_stats.long_distance_added,
                    "skipped_not_suggested": self._completion_stats.skipped_not_suggested,
                    "capped":                self._completion_stats.capped,
                    "notes":                 list(self._completion_stats.notes),
                },
                # #963 — relations rewritten to related-to, per type pair.
                "related_to_downgrades": _publish_downgrades(self._downgrades),
            }
            report_kwargs["allow_custom"] = True
            report_kwargs["x_synthesis_stats"] = synthesis
            # Preserve the source date and its provenance separately from the native
            # `published` timestamp (ADR-0063, ADR-0120). File metadata is excluded.
            if _src_pub:
                report_kwargs["x_source_published"] = _src_pub

            enrichment: dict = {}
            if self.merge is not None:
                enrichment = {
                    "baseline_sha256": self.baseline.index.sha256,
                    "baseline_bundle_id": self.baseline.index.bundle_id,
                    "built_at": self.build_time.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                    "counts": {
                        "baseline_kept": len(self.merge.kept),
                        "baseline_stated": len(self.merge.stated),
                        "baseline_dropped": len(self.merge.dropped),
                        "merged_into_baseline": len(self.merge.remap),
                    },
                    "synthesis": synthesis,
                }
            d: dict | None = None
            if chosen is not None:
                # The chosen Report is re-issued under its own id: what the document
                # states that is not in it yet is added (D1), baseline objects and edges
                # alike (in_report holds both, once each); only the refs to baseline
                # objects that no longer ship (an analyst rejection) leave it.
                added = [i for i in dict.fromkeys(in_report) if i not in listed]
                d = reissue_report(self.baseline.objects[chosen], self.merge.kept, added, enrichment,
                                   source_ref, self.build_time)
                if not d["object_refs"]:
                    # Everything it lists was rejected and the document adds nothing:
                    # a Report needs one reference (STIX 2.1), so it does not ship.
                    logger.warning(f"[Stage 4] the chosen Report {chosen} is not re-issued: "
                                   f"none of its references ships")
                    self.led.left_out(chosen, "baseline", "baseline_report_empty")
                    d = None
            if d is not None:
                attached_file = None
                if files:
                    # The source file joins the re-issued Report, unless the baseline
                    # already attaches a file of that name (an OpenCTI export has its own).
                    attached = [f for f in d.get("x_opencti_files") or [] if isinstance(f, dict)]
                    if not any(f.get("name") == files[0]["name"] for f in attached):
                        d["x_opencti_files"] = attached + files
                        attached_file = files[0]["name"]
                bundle_ids = {o.id for o in self.stix_objects}
                removed_refs = [r for r in self.baseline.objects[chosen].get("object_refs", [])
                                if r not in self.merge.kept and r not in bundle_ids]
                reissued = stix2.parse(d, allow_custom=True)
                self.stix_objects.append(reissued)
                # The one property this ADR adds to the Report as received (ADR-0093).
                # added_refs counts the refs the Report did not list before (the stated
                # ones it already listed are not new).
                self.led.object(reissued, "baseline_report_upsert", added_refs=len(added), removed_refs=removed_refs,
                                attached_file=attached_file)
                self.baseline.verbatim[chosen] = d
                self.reissued_id = chosen
            elif not in_report:
                # Only kept baseline objects the document does not state: a Report
                # with no reference is not STIX, so the bundle has none.
                logger.warning("[Stage 4] no Report: the document states nothing the bundle holds")
            else:
                if self.merge is not None:
                    report_kwargs["x_ctiparsor_enrichment"] = enrichment
                # The source the page or the analyst gave (#978), after the original document.
                publisher_ref = source_reference(self.report_source)
                if publisher_ref is not None:
                    ext_refs.append(stix2.ExternalReference(**publisher_ref))
                    report_kwargs["external_references"] = ext_refs
                reliability = source_reliability(self.report_source)
                if reliability is not None:
                    report_kwargs["x_opencti_reliability"] = reliability
                try:
                    report = stix2.Report(**report_kwargs)
                    self.stix_objects.append(report)
                    self.led.object(report, "report", **publication)
                except Exception as exc:
                    # Fallback without optional fields if stix2 rejects them.  Every
                    # optional field outside report_core is lost; the log and ledger
                    # say which ones and why.
                    dropped = sorted(set(report_kwargs) - report_core.keys())
                    logger.warning(f"[Stage 4] report built without its optional fields {dropped}: "
                                   f"{type(exc).__name__}: {exc}")
                    report = stix2.Report(**report_core)
                    self.stix_objects.append(report)
                    self.led.object(report, "report", fallback="optional_fields_dropped",
                                    dropped_fields=dropped, error=f"{type(exc).__name__}: {exc}", **publication)

    def _add_mentions(self, known: list[dict], new: list[dict]) -> None:
        """Two rows of one name (two types, two extractors) hold the same occurrences: each once."""
        known.extend(m for m in new if m not in known)

    def _mention_dicts(self, ms) -> list[dict]:
        return [{"start": m.start, "end": m.end, "sentence": m.sentence, "mapped": m.mapped}
                for m in ms]

    def _describe(self, d: dict) -> None:
        # #966 — x_ctiparsor_mentions: the entity's mention spans in the
        # report's original coordinates (x_ prefix is spec-legal; the parse
        # below runs with allow_custom=True).  Unmapped mentions carry
        # null start/end and mapped=false — never an invented position.
        _ms = self.mention_spans_by_id.get(str(d.get("id") or ""))
        if _ms and self._export_mentions:
            d["x_ctiparsor_mentions"] = _ms
        if d["type"] == "relationship":
            d["description"] = justify(d, self.led.objects.get(d["id"]), self.names)
        elif d["type"] == "attack-pattern":
            # The quote Stage 3f verified comes first, then the report's
            # sentences that name the technique; the model's summary follows,
            # marked as such (ADR-0107).
            quotes: list[str] = []
            evidence = self.ttp_evidence.get(d["id"])
            if evidence:
                quotes.append(evidence)
            seen_quotes = {quote_key(q) for q in quotes}
            for sentence in self.mentions.get(d["id"], []):
                if quote_key(sentence) not in seen_quotes:
                    seen_quotes.add(quote_key(sentence))
                    quotes.append(sentence)
            described = technique_description(self.report_name, quotes, d.get("description") or "")
            if described:
                d["description"] = described
        elif self.mention_text.get(d["id"]) and not d.get("description"):
            d["description"] = self.mention_text[d["id"]]

    def _markings_and_provenance(self) -> None:
        # --- Provenance + sharing markings — stamp every object ---
        # Authoring Identity (created_by_ref) + TLP/PAP object markings.  The author
        # Identity and marking-definitions are added to the bundle but kept OUT of
        # the Report's object_refs (bundle-level provenance, not report contents).
        self.author = _authoring_identity()

        self.marking_defs = []
        self.marking_refs = []

        # Per-job tlp_level wins; otherwise the STIX_TLP default.  Always one
        # marking: an unknown level raised above this line (ADR-0073).
        tlp_marking = _tlp_marking(self.tlp_level)
        self.marking_defs.append(tlp_marking)
        self.marking_refs.append(tlp_marking.id)

        pap_marking = _pap_marking(self.pap_level)
        if pap_marking is not None:
            self.marking_defs.append(pap_marking)
            self.marking_refs.append(pap_marking.id)

        # The baseline's kept objects keep their own markings and author, and the
        # re-issued Report is not stamped either (ADR-0090, §4.5).
        self.skip_ids = frozenset(self.merge.kept) if self.merge is not None else frozenset()
        if self.reissued_id is not None:
            self.skip_ids |= {self.reissued_id}

        # The context ADR-0093 writes into each object: a relationship says why it
        # exists, and a named object the report never describes quotes the report's
        # sentences about it.  Neither touches a kept baseline object or the re-issued
        # Report (`skip_ids`), which go out as they are.
        self.describe_on = False
        try:
            self.names = _display_names(self.stix_objects)
            # #966 — x_ctiparsor_mentions: every mention span of the entity behind an
            # object, as offsets in the ORIGINAL report text.  Raw entities carry
            # the spans their extractor recorded; a name that only the LLM's lists
            # hold is located in the report text here, once (its citation from
            # entity_quotes when it has one).


            mentions_by_key: dict[str, list[dict]] = {}
            for e in self.raw_entities:
                if e.mentions and not has_literal_value(e):
                    self._add_mentions(mentions_by_key.setdefault(_url_value_key(e.value), []),
                                       self._mention_dicts(e.mentions))
            _quotes = {q.name.lower(): (q.evidence_text or "").strip()
                       for q in getattr(self.llm_result, "entity_quotes", []) if q.name}
            _llm_names = {n for n in (*self.llm_result.threat_actors, *self.llm_result.malware_families,
                                      *self.llm_result.tools) if n}
            if self.llm_result.campaign_name:
                _llm_names.add(self.llm_result.campaign_name)
            for _c in getattr(self.llm_result, "campaigns", ()) or ():
                if _c.name:
                    _llm_names.add(_c.name)
            for t in self.llm_result.ttps:
                if t.technique_name:
                    _llm_names.add(t.technique_name)
            _index = MentionIndex(self.report_text) if self.report_text else None
            for name in _llm_names:
                key = name.lower()
                if key not in mentions_by_key and self.report_text:
                    _ms = entity_mentions(self.report_text, name, quote=_quotes.get(key) or None, index=_index)
                    if _ms:
                        mentions_by_key[key] = self._mention_dicts(_ms)
            del _index              # as large as the report, and of no use below
            self.mention_spans_by_id = {}
            for entity, sco in self.entity_scos:
                if not entity.mentions or not has_literal_value(entity):
                    continue
                sco_id = str(_field(sco, "id"))
                self.mention_spans_by_id.setdefault(sco_id, []).extend(self._mention_dicts(entity.mentions))
                indicator = self.sco_id_to_indicator.get(sco_id)
                if indicator is not None:
                    self.mention_spans_by_id[str(_field(indicator, "id"))] = self.mention_spans_by_id[sco_id]
            for o in self.stix_objects:
                oid = str(_field(o, "id") or "")
                if oid in self.mention_spans_by_id:
                    continue
                nm = str(_field(o, "name") or "")
                keys = [nm.lower()]
                # An attack-pattern is also keyed by its ATT&CK id (#966): a Stage 2
                # TTP row's value is the id, not the technique's name.
                for ref in _field(o, "external_references") or []:
                    ext = _field(ref, "external_id")
                    if ext:
                        keys.append(str(ext).lower())
                # An Indicator reads "Indicator: <value>" / "Malicious IoC: <value>".
                if nm.startswith("Indicator: ") or nm.startswith("Malicious IoC: "):
                    keys.append(_url_value_key(nm.split(":", 1)[1].strip()))
                for key in keys:
                    if key in mentions_by_key:
                        self.mention_spans_by_id[oid] = mentions_by_key[key]
                        break
            # An object can carry another name than the report writes ("Play" ships as Playcrypt), and two
            # names can be one object: the ledger says which rows it comes from (#966).
            _typed = {str(_field(o, "id")): _field(o, "type") for o in self.stix_objects}
            for entry in self.led.entities:
                oid, written = str(entry.get("stix_id") or ""), mentions_by_key.get(_url_value_key(entry["value"]))
                if not written or _typed.get(oid) not in MENTION_TYPES or self.mention_spans_by_id.get(oid) is written:
                    continue
                merged = list(self.mention_spans_by_id.get(oid, []))
                self._add_mentions(merged, written)
                self.mention_spans_by_id[oid] = sorted(
                    merged, key=lambda m: (m["start"] is None, m["start"] or 0))[:MENTION_CAP]
            # #1396: the ledger says which object each entity became, under any name.  Two
            # objects of one name keep their own passages.
            chosen_by_id: dict[str, list[dict]] = {}
            read_by_analyst = self.chosen_mentions or {}
            for entry in self.led.entities if read_by_analyst else ():
                chosen = read_by_analyst.get(f"{entry['entity_type']}:{entry['value'].lower()}")
                if not chosen or not entry.get("stix_id"):
                    continue
                targets = [entry["stix_id"]]
                # One observable can have several Indicators (a domain, a URL without its
                # scheme): the passage goes to the one of this value.
                for o in self.stix_objects:
                    if (_field(o, "type") == "indicator"
                            and str(_field(o, "name")).partition(": ")[2].lower() == entry["value"].lower()):
                        targets.append(str(_field(o, "id")))
                for target in targets:
                    _add_passages(chosen_by_id.setdefault(target, []), self._mention_dicts(chosen))
            for oid, passages in chosen_by_id.items():
                _add_passages(passages, self.mention_spans_by_id.get(oid, []))
                self.mention_spans_by_id[oid] = passages[:MENTION_CAP]
            self.mentions = find_mentions(self.report_text, {
                str(_field(o, "id")): _mention_names(o)
                for o in self.stix_objects
                if _field(o, "type") in MENTION_TYPES and _field(o, "id") not in self.skip_ids
                # A technique is searched even when it already carries the model's
                # summary: the report's sentences are what justify it (ADR-0107).
                and (_field(o, "type") == "attack-pattern" or not _field(o, "description"))
            }, cased=_cased_forms())
            self.mention_text = {oid: mention_description(self.report_name, s) for oid, s in self.mentions.items()}

            self._export_mentions = export_mentions()

            self.describe_on = True
        except Exception as exc:
            # Context must never cost the bundle; without names, a description
            # would show ids, so none is written.
            logger.warning(f"[Stage 4] no context written: {type(exc).__name__}: {exc}")

        # Names of the rows that do not ship come from withheld_entity_names (None = unknown)
        # and from Stage 4's own held rows; the baseline's rejected objects are always known.
        self.object_aliases = collect_object_aliases(
            [self.author, *self.stix_objects], self.registered_names, self.report_text, self.led,
            skip_ids=self.skip_ids,
            withheld_entities=self.withheld_entity_names,
            held_names=[row.name for row in self.llm_result.entity_review if row.verified_type is None],
            rejected_objects=[] if self.baseline is None else
            [self.baseline.objects[oid] for oid in sorted(self.baseline.excluded) if oid in self.baseline.objects],
            other_objects=[] if self.baseline is None else
            [self.baseline.objects[oid] for oid in sorted(self.baseline.index.imported_ids)
             if oid in self.baseline.objects],
        )

    def _prop_mention_names(self, o) -> list[str]:
        names = _mention_names(o)
        nm = str(_field(o, "name") or "")
        if nm.startswith("Indicator: ") or nm.startswith("Malicious IoC: "):
            names = [*names, nm.split(":", 1)[1].strip()]
        return names

    def _indicator_role(self, sco_id: str) -> tuple[str, str | None]:
        decision = self._role_by_sco.get(sco_id)
        # No role context (IOC_ROLE_FILTER off): today's behaviour is malicious.
        return (decision.role, decision.sentence) if decision is not None else ("malicious", None)

    def _properties_and_bundle(self) -> stix2.Bundle:
        # ── #975 lot 2 — governed object properties with citations (ADR-0139) ──
        # The mention sentences of every object the pass governs (named objects and
        # Indicators: an Indicator also reads as the IoC value it carries).  A
        # value is written only with the sentence that states it; Indicators get
        # their base indicator_types from the observable's role (#958), cited by
        # the role's sentence or the first mention sentence.

        _prop_names = {
            str(_field(o, "id")): self._prop_mention_names(o)
            for o in self.stix_objects
            if _field(o, "type") in PROPERTIES_BY_STIX_TYPE and _field(o, "id") not in self.skip_ids
        }
        _prop_sentences = find_mentions(self.report_text, _prop_names, cased=_cased_forms()) if self.report_text else {}

        _indicator_roles = {
            str(_field(indicator, "id")): self._indicator_role(sco_id)
            for sco_id, indicator in self.sco_id_to_indicator.items()
        }
        object_props = collect_object_properties(
            self.stix_objects, self.report_text, self.led,
            mention_sentences=_prop_sentences,
            skip_ids=self.skip_ids,
            property_infer=self.property_infer,
            indicator_roles=_indicator_roles,
        )
        stamped = _stamp_objects(self.stix_objects, self.author.id, self.marking_refs, skip_ids=self.skip_ids,
                                 describe=self._describe if self.describe_on else None, ledger=self.led,
                                 object_aliases=self.object_aliases, object_properties=object_props)
        self.led.object(self.author, "author_identity")
        for _m in self.marking_defs:
            self.led.object(_m, "marking")
        self.led.finalize(self.stix_objects)

        # A baseline can hold CTIParsor's own identity or marking (the same id, the
        # same content, checked at intake): the first one stays, and a bundle never
        # holds two objects of one id.  Only with a baseline: a full build ships
        # exactly what it shipped before (ADR-0090 I1).
        shipped: list = [self.author, *self.marking_defs, *stamped]
        if self.merge is not None:
            unique: dict[str, Any] = {}
            for obj in shipped:
                unique.setdefault(obj.id, obj)
            shipped = list(unique.values())

        _warn_repeated_ids(shipped)

        # allow_custom so Relationship x_evidence_label (and any x_ props) pass
        # through Bundle construction + serialization without rejection.
        return stix2.Bundle(objects=shipped, allow_custom=True)


def build_stix_bundle(
    raw_entities: list[RawEntity],
    llm_result: LLMEnrichmentResult,
    report_name: str,
    *,
    report_text: str = "",
    original_filename: str = "",
    source_hash: str | None = None,
    source_bytes: bytes | None = None,
    cve_metadata: dict[str, dict] | None = None,
    relationship_policy: dict | None = None,
    tlp_level: str | None = None,
    pap_level: str | None = None,
    long_distance_infer=None,
    graph_completion: bool = True,
    ledger: MappingLedger | None = None,
    document_anchor=None,
    baseline=None,
    refused_relationships: list[RefusedRelationship] | None = None,
    indicators: bool = True,
    withheld_entity_names: Mapping[str, str] | None = None,
    chosen_mentions: Mapping[str, list[Mention]] | None = None,
    object_property_infer: Callable[[str, str, list[str]], str] | None = None,
    generic_review: GenericReview | None = None,
    report_source: SourceInfo | None = None,
) -> stix2.Bundle:
    """
    Converts all extracted entities to STIX 2.1 objects and returns a Bundle.

    New optional keyword arguments:
      report_text       — full extracted text of the ingested document.
                          The Report's description is Markdown built from it
                          (ADR-0093): the source, the count of each object
                          type, then the text.  The sentences that describe an
                          unannotated object are taken from it too.
      original_filename — original filename (e.g. "apt29_report.pdf").
                          Used to determine the artifact MIME type and to
                          add a human-readable external reference.
      source_hash       — SHA-256 hex digest of the original uploaded file.
                          Included on the artifact SCO (STIX 2.1 §4.4) for
                          verification, alongside its embedded content.
      source_bytes      — raw bytes of the original uploaded file (ADR-0043).
                          Required to create the artifact SCO at all: STIX 2.1
                          requires exactly one of payload_bin/url on an
                          Artifact, so a hash alone is not valid STIX and
                          produces no object. Base64-encoded internally into
                          payload_bin, making the bundle self-contained.
                          The Report attaches the same file as x_opencti_files
                          (ADR-0093).

    Mapping:
    - IP, domain, URL, hash  → SCO  (Cyber-observable Object)
    - Malware, ThreatActor   → SDO  (Domain Object)
    - AttackPattern, Tool    → SDO
    - CVE                    → Vulnerability SDO
    - IoC + malware link     → Indicator SDO  + indicates → Malware
    - Semantic relations     → Relationship SRO (deduplicated)
    - Source document        → artifact SCO + report.x_opencti_files (+ report.description)
    - Relationship policy    → pinned rules override inferred verbs

    relationship_policy — optional dict loaded from the database.
      Shape: { "version": 1, "global": "enforce"|"auto",
               "rules": [{ "src": stix_type, "verb", "tgt": stix_type,
                           "mode": "pin"|"auto", "enabled": bool }] }
      Resolution (mirrors the frontend preview logic):
        • global == "auto"              → keep pipeline verb (always)
        • rule exists + enabled + pin   → replace verb with rule.verb
        • otherwise                     → keep pipeline verb

    tlp_level — optional TLP level ("RED"|"AMBER"|"GREEN"|"WHITE", case
      insensitive). When set, a TLP marking-definition is added to the
      bundle and referenced via object_marking_refs on every object.

    pap_level — optional PAP level ("RED"|"AMBER"|"GREEN"|"WHITE", case
      insensitive). When set, a "statement" marking-definition encoding
      "PAP:<level>" is added and referenced the same way as TLP.

    long_distance_infer — optional callable (central, topic, report_text) ->
      InferredEdge | None for Stage 4b's long-distance step (ADR-0013).  Keeps
      the mapping network-free by default; callers build it with
      stage4c_long_distance.default_long_distance_inferer(policy) so it is only
      active when the policy enables completion.long_distance AND the LLM
      provider is ready.

    ledger — optional MappingLedger (ADR-0061) filled with what became of each
      input entity and relationship (emitted, merged into another object or
      edge, or dropped and why), why each generated object and edge exists, and
      what Stage 4b removed.  The bundle itself is identical with or without it.

    document_anchor — the report's publication date and its source
      (pipeline.temporal.Anchor, ADR-0063 §4). A non-empty string anchor value
      from any source except file metadata is carried as `x_source_published`.
      Report `published` and IoC Indicator `valid_from` use the same usable
      source day at midnight UTC or the same build time (ADR-0120).

    report_source — the publisher, address and reliability of the source
      (pipeline.report_source, #978), or None.  The Report CTIParsor builds
      names them in its external_references and, when a reliability is chosen,
      in `x_opencti_reliability`.  A re-issued baseline Report is not changed.

    baseline — optional baseline_stix.BaselineBuild (ADR-0090), merged after
      Stage 4b: its kept objects join the bundle as received, the CTIParsor
      objects they match are replaced by them, and the chosen Report of the
      baseline, when it has one, is re-issued as an upsert in place of a
      CTIParsor Report (its `verbatim` and `trusted` are filled).  Without it
      the bundle is the same as before.

    generic_review — optional GenericReview (ADR-0146).  With it, a row that
      ends as `related-to` and that nobody decided is left out, recorded in the
      ledger as `dropped / held_for_review` and returned in its `held`; the
      long-distance step proposes no `related-to` either.  Without it every row
      ships, as a caller that stores nothing expects.

    refused_relationships — the relationship rows that do not ship: rejected
      by an analyst, or held for review and not yet decided (ADR-0082).  Each
      is resolved as a shipping row is, and none of their triples is built
      back — not by the actor × targeted country/sector product, a pinned
      rule, nor Stage 4b (ADR-0013, amendment 2026-10-26); the ledger's
      `refused` lists what was not built.

    chosen_mentions - {"entity type:lower-case name": mentions} for the names an
      analyst read somewhere (#1396): they come first on the object the entity
      became, also when it ships under another name.

    withheld_entity_names - {name: reason} for the names that do not ship: the
      rows the mode leaves out (`rejected_by_analyst`, `held_for_review`,
      `not_reviewed`) and the active deny rows (`denied`). Used only for the
      object aliases (#975, object_aliases.py), so a name in it keeps no alias.
      The pipeline run and the finalize pass it, complete (an empty mapping when
      nothing is withheld). None means the caller does not know the names: an
      alias is then published only if a shipping row carries its spelling, and
      any other is refused `not_checked`. Only callers outside those two paths
      (scripts, the replay) pass None.

    object_property_infer — optional callable (name, stix_type, passages) ->
      raw JSON, the closed question of #975 lot 2 (ADR-0139): one question per
      named object over its mention sentences, answered with cited values in
      the STIX 2.1 open vocabularies.  None (the default) keeps the pass
      deterministic: only the lexicon on the mention sentences runs, and the
      mapping stays network-free, exactly like `long_distance_infer`.  A caller
      that injects one must have passed the TLP egress gate (ADR-0097) first.

    Relationship dates (ADR-0063 §7): each SRO carries every assertion in
    `x_temporal_assertions`; `start_time` / `stop_time` are set only where the
    policy's `temporal_export.mode` allows (`faithful` by default: a verified
    instant; `day`: also a verified day, projected and labelled as such).

    indicators — False when `indicator` is outside the report's extraction scope
      (ADR-0117): no Indicator is built, for an IoC association, a remaining IoC
      or a quoted detection rule; each observable's ledger entry says
      `no_indicator: "out_of_scope"`, and each quoted rule is `dropped` with that
      reason.  The observables ship alone, so an edge that
      STIX routes through an Indicator is dropped as `no_indicator`.  The
      baseline's own Indicators are untouched.
    """

    return _BundleBuild(
        raw_entities,
        llm_result,
        report_name,
        report_text=report_text,
        original_filename=original_filename,
        source_hash=source_hash,
        source_bytes=source_bytes,
        cve_metadata=cve_metadata,
        relationship_policy=relationship_policy,
        tlp_level=tlp_level,
        pap_level=pap_level,
        long_distance_infer=long_distance_infer,
        graph_completion=graph_completion,
        ledger=ledger,
        document_anchor=document_anchor,
        baseline=baseline,
        refused_relationships=refused_relationships,
        indicators=indicators,
        withheld_entity_names=withheld_entity_names,
        chosen_mentions=chosen_mentions,
        property_infer=object_property_infer,
        generic_review=generic_review,
        report_source=report_source,
    ).run()


def _attack_ids_by_name(ttps) -> dict[str, str]:
    """The ATT&CK id each technique name (lower-cased) carries in `ttps`. A name given with several ids is
    left out: nothing says which one a mention without an id means (#1684)."""
    ids: dict[str, dict[str, str]] = {}
    for ttp in ttps:
        mitre_id = (ttp.mitre_id or "").strip()
        if mitre_id:
            ids.setdefault(ttp.technique_name.strip().lower(), {}).setdefault(mitre_id.upper(), mitre_id)
    return {name: next(iter(found.values())) for name, found in ids.items() if len(found) == 1}


def verify_ioc_coverage(raw_entities: list[RawEntity], bundle: stix2.Bundle,
                        report_text: str = "", indicators: bool = True) -> dict:
    """
    Verify that every observable IoC extracted by Stage 2 (regex / defang) is
    represented in *bundle* as a STIX SCO **and** has an Indicator built from it.

    This is a completeness audit: it catches IoCs that were extracted but then
    silently dropped from the bundle (e.g. an observable type with no STIX
    pattern mapping, so no Indicator is generated).

    Detection is exact, not heuristic: SCO ids are the deterministic UUIDv5 the
    stix2 library derives from the observable value, and Indicator ids are the
    deterministic ids build_stix_bundle assigns (from their pattern, as OpenCTI
    does — ADR-0066).  We recompute
    both and check membership in the bundle.

    `indicators` False (`indicator` outside the extraction scope, ADR-0117): an IoC
    without an Indicator is not missing, and `ok` depends on the SCOs only.

    `report_text` lets the #958 role rules re-judge each observable from its
    citing sentence; a non-malicious role counts as held back by design, like
    `benign`, not as missing.

    Returns a report dict:
        {
          "total_iocs":        int,   # distinct observable IoCs from regex/defang
          "with_sco":          int,
          "with_indicator":    int,
          "missing_sco":       [{"value", "type"}, ...],
          "missing_indicator": [{"value", "type"}, ...],
          "benign":            [{"value", "type", "reason"}, ...],  # no Indicator, by design
          "held_by_role":      [{"value", "type", "role", "reason"}, ...],  # #958: no Indicator, the role says why
          "skipped":           [{"value", "type", "reason"}, ...],  # not counted: no SCO by design
          "ok":                bool,  # True iff every IoC has its SCO, and its Indicator unless benign or role-held
        }
    """
    bundle_ids = {obj.id for obj in bundle.objects if hasattr(obj, "id")}
    # The hosts of the bundle by type and value: a traffic's id depends on its host's id, so on the case
    # the host was first written in (#1685).
    hosts: dict[tuple[str, str], list] = defaultdict(list)
    for obj in bundle.objects:
        if _field(obj, "type") in _HOST_SCO:
            hosts[(str(_field(obj, "type")), str(_field(obj, "value")).lower())].append(obj)

    total = with_sco = with_indicator = 0
    missing_sco: list[dict] = []
    missing_indicator: list[dict] = []
    benign: list[dict] = []
    held_by_role: list[dict] = []
    skipped: list[dict] = []
    seen: set[tuple[str, str]] = set()
    role_ctx = ioc_role.ReportContext(report_text) if (ioc_role.enabled() and report_text) else None
    if role_ctx is not None:
        role_ctx.index_values([e.value for e in raw_entities
                               if e.entity_type in _OBSERVABLE_IOC_TYPES
                               and not (e.mentions and has_literal_value(e))])

    for entity in raw_entities:
        if entity.entity_type not in _OBSERVABLE_IOC_TYPES:
            continue
        # #1263: the observable identity is `_observable_key` — a URL keeps its
        # path's case, so /Path and /path count as the two IoCs they are.
        key = _observable_key(entity)
        if key in seen:
            continue
        seen.add(key)
        # #1006: a host+path without a scheme is no url SCO (not_a_uri), but it is
        # covered: its observable is the host's domain-name SCO, its Indicator the
        # LIKE pattern over url:value.  Only a scheme-less value with no path at all
        # stays skipped.
        schemeless = (entity.entity_type == EntityType.URL
                      and _schemeless_url_path(entity.value) is not None)
        if entity.entity_type == EntityType.URL and not _is_uri(entity.value) and not schemeless:
            skipped.append({"value": entity.value, "type": entity.entity_type.value,
                            "reason": "not_a_uri"})
            continue
        total += 1

        if schemeless:
            sco = stix2.DomainName(value=_schemeless_host(entity.value))
        elif entity.entity_type == EntityType.NETWORK_TRAFFIC:
            sco = _covered_traffic_sco(entity.value, hosts, bundle_ids)
        else:
            sco = _entity_to_sco(entity)
        has_sco = sco is not None and getattr(sco, "id", None) in bundle_ids

        # The Indicator id is its pattern's (ADR-0066), so rebuild the pattern.
        pattern = _build_stix_pattern(entity.value, sco) if sco is not None else None
        has_indicator = pattern is not None and stix_ids.indicator_id(pattern) in bundle_ids

        record = {"value": entity.value, "type": entity.entity_type.value}
        if has_sco:
            with_sco += 1
        else:
            missing_sco.append(record)
        why = _benign(sco) if sco is not None else None
        if has_indicator:
            with_indicator += 1
        elif not indicators:
            pass   # out of scope: no Indicator was asked for
        elif why:
            benign.append({**record, "reason": why})
        else:
            decision = ioc_role.role_for_entity(entity, role_ctx) if role_ctx is not None else None
            if decision is not None and decision.role != ROLE_MALICIOUS:
                held_by_role.append({**record, "role": decision.role, "reason": decision.reason})
            else:
                missing_indicator.append(record)

    return {
        "total_iocs":        total,
        "with_sco":          with_sco,
        "with_indicator":    with_indicator,
        "missing_sco":       missing_sco,
        "missing_indicator": missing_indicator,
        "benign":            benign,
        "held_by_role":      held_by_role,
        "skipped":           skipped,
        "ok":                not missing_sco and not missing_indicator,
    }


# SCO type -> (the entity type benign_reason judges, the property holding the value).
# A mutex is not here: a mutex named by a GUID is the malware's own, a real IoC.
_SCO_ENTITY_TYPE = {"ipv4-addr": (EntityType.IPV4, "value"), "ipv6-addr": (EntityType.IPV6, "value"),
                    "domain-name": (EntityType.DOMAIN, "value"), "url": (EntityType.URL, "value"),
                    "file": (EntityType.FILE, "name"),
                    "windows-registry-key": (EntityType.REGISTRY_KEY, "key"),
                    "user-account": (EntityType.USER_ACCOUNT, "user_id")}


def _benign(sco) -> str | None:
    """Why this observable gets no Indicator (pipeline/benign.py), or None."""
    entry = _SCO_ENTITY_TYPE.get(_field(sco, "type") or "")
    if entry is None:
        return None
    if entry[0] == EntityType.FILE and _field(sco, "hashes"):
        # A hash names the content: `rundll32.exe` with a hash may be a
        # trojanised copy, and the Indicator is on the hash (ADR-0095).
        return None
    return benign_reason(entry[0], _field(sco, entry[1]) or "")


_HOST_SCO = {"ipv4-addr": stix2.IPv4Address, "ipv6-addr": stix2.IPv6Address,
             "domain-name": stix2.DomainName}


def _network_traffic_sco(value: str, scos: list, value_to_sco: dict, canonical_to_sco: dict,
                         ledger: MappingLedger | None, typed: dict | None = None):
    """A `network-traffic` to the destination `value` names, or None (ADR-0069).

    The destination is the observable already built for that host, or a new
    one (recorded in the ledger as the traffic's endpoint).  It used to be a
    `Software(name=value)` placeholder, which lost the type and the endpoint.

    typed: the (type, value) -> SCO index of `_map_iocs_to_scos_typed`.  A new
    host goes in it too, so an entity naming that host later is the same
    observable, not a second object with the same id (#364).
    """
    d = parse_network_traffic(value)
    if d is None:
        return None
    if typed is not None:
        # #781: the host is looked up by its own type: a File or a mutex named
        # like the host is not the destination, and a reference to it is not a
        # valid dst_ref.
        host = typed.get((_SCO_ENTITY_TYPE[d.host_type][0].value, d.host.lower()))
    else:
        host = value_to_sco.get(d.host) or canonical_to_sco.get(d.host)
    if host is None:
        host = _HOST_SCO[d.host_type](value=d.host)
        scos.append(host)
        # setdefault: a same-valued SCO of another type keeps its value index entry.
        value_to_sco.setdefault(d.host, host)
        canonical_to_sco.setdefault(d.host, host)
        if typed is not None:
            typed[(_SCO_ENTITY_TYPE[d.host_type][0].value, d.host.lower())] = host
        if ledger is not None:
            ledger.object(host, "network_traffic_endpoint", traffic=value)
    kwargs: dict = {"dst_ref": host.id, "protocols": list(d.protocols)}
    if d.port is not None:
        kwargs["dst_port"] = d.port
    try:
        return stix2.NetworkTraffic(**kwargs)
    except Exception as exc:
        # The caller records the entity as dropped; this says it was the build.
        logger.warning(f"[Stage 4] network-traffic not built for {value!r}: {type(exc).__name__}: {exc}")
        return None


def _covered_traffic_sco(value: str, hosts: dict[tuple[str, str], list], bundle_ids: set):
    """The `network-traffic` of `value` that the bundle holds, through any of its hosts written like the
    destination whatever the case; else the one a new host gives, which the bundle does not hold."""
    d = parse_network_traffic(value)
    if d is None:
        return None
    key = (_SCO_ENTITY_TYPE[d.host_type][0].value, d.host.lower())
    for host in hosts.get((d.host_type, d.host.lower()), []):
        sco = _network_traffic_sco(value, [], {}, {}, None, {key: host})
        if sco is not None and sco.id in bundle_ids:
            return sco
    return _network_traffic_sco(value, [], {}, {}, None)


def _url_key(value: str) -> str:
    """A URL as one observable: scheme and host lower-cased, the rest as written.

    Lower-casing the whole value merged https://h/A and https://h/a, which
    a server may serve as two resources (#289)."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return value
    if not parts.scheme or not parts.netloc:
        return value
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment))


def _add_passages(passages: list[dict], more: list[dict]) -> None:
    """Append to `passages` the mentions of `more` that cover no text already in it."""
    for m in more:
        if not any(m == p if m["start"] is None or p["start"] is None
                   else m["start"] < p["end"] and p["start"] < m["end"] for p in passages):
            passages.append(m)


def _url_value_key(value: str) -> str:
    """`value` as the key of the value indexes (value_to_sco, ioc_value_by_key):
    a URI keeps its path's case (`_url_key`, #289) so `https://h/Path` and
    `https://h/path` stay two entries (#1263); anything else — a scheme-less
    host+path (#1006), a domain, a hash — lower-cases as before."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return value.lower()
    if parts.scheme and parts.netloc:
        return _url_key(value)
    return value.lower()


def _value_index_key(entity: RawEntity) -> str:
    """The value-index key of `entity`: the URL form for a URL (path case kept,
    #1263), the lower-cased value for every other type."""
    if entity.entity_type == EntityType.URL:
        return _url_value_key(entity.value)
    return entity.value.lower()


def _schemeless_url_path(value: str) -> str | None:
    """`value` when it is a host+path written without a scheme ("evil-c2.com/gate.php",
    #1006), else None.  A url SCO cannot carry it — a value without a scheme is not
    a URI and Stage 5 refuses it — so Stage 4 patterns it with LIKE over url:value
    instead of inventing a scheme.  A trailing "/" alone ("evil.com/") is no path."""
    if not value or "://" in value:
        return None
    host, sep, path = value.partition("/")
    if not sep or not path.strip("/") or "." not in host:
        return None
    if any(ch.isspace() for ch in value):
        return None
    return value


def _schemeless_host(value: str) -> str:
    """The host of a `_schemeless_url_path` value, lower-cased, port stripped
    ("evil-c2.com:8080/gate.php" -> "evil-c2.com": the port stays in the LIKE
    pattern, but the observable is the host's domain-name SCO)."""
    return value.partition("/")[0].split(":")[0].lower()


def _observable_key(entity: RawEntity) -> tuple[str, str]:
    """What makes two entities one observable: their type, and their value
    normalized as that type allows (literal host artifacts keep their case;
    registry keys, URLs and ASNs each have their own rules). The value
    alone merged a file and a mutex both named svchost.exe into one SCO (#289)."""
    if entity.entity_type == EntityType.COMMAND_LINE:
        # The trim OpenCTI's process id uses (stix_ids.process_id): one id, one observable.
        return (entity.entity_type.value, stix_ids.js_trim(entity.value))
    if has_literal_value(entity):
        return (entity.entity_type.value, entity.value)
    if entity.entity_type == EntityType.URL:
        return (entity.entity_type.value, _url_key(entity.value))
    if entity.entity_type == EntityType.ASN:
        # #779: "AS12345" and "12345" are one autonomous-system (_entity_to_sco
        # builds it from the number alone).  Not a number: the value as written.
        num = entity.value.upper().removeprefix("AS").strip()
        if num.isdigit():
            try:
                return (entity.entity_type.value, str(int(num)))
            except ValueError:    # a digit character int() refuses, e.g. "²"
                pass
    return (entity.entity_type.value, _expand_registry_hive(entity.value).lower())


def _map_iocs_to_scos(
    entities: list[RawEntity], ledger: MappingLedger | None = None,
) -> tuple[list, dict[str, object]]:
    """SCO objects and a value -> SCO index (the first SCO of each value; a URL
    is keyed by its `_url_key` form, path case kept — #1263); `_map_iocs_to_scos_typed`
    also gives each entity its own SCO."""
    scos, value_to_sco, _pairs = _map_iocs_to_scos_typed(entities, ledger)
    return scos, value_to_sco


def _map_iocs_to_scos_typed(
    entities: list[RawEntity], ledger: MappingLedger | None = None,
) -> tuple[list, dict[str, object], list[tuple[RawEntity, object]]]:
    """
    Creates SCO objects and returns both the list and a value→SCO index.
    Each entity is mapped to its SCO exactly once.

    ledger: when given, each observable entity's outcome is recorded — the SCO
    it became, the SCO it duplicates, or why none could be built (ADR-0061).
    """
    scos: list = []
    value_to_sco: dict[str, object] = {}
    # Tracks the value as it will actually appear in the STIX output --
    # hive-expanded for a registry key (_expand_registry_hive is a no-op for
    # every other entity type), lowercased -- mapped to the SCO already built
    # for it. Deduping on the raw value alone let two different report
    # surface forms of the same key ("HKLM\Software\Run" and
    # "HKEY_LOCAL_MACHINE\Software\Run", both realistic in one report) both
    # through as "distinct," and both expand to the identical key at
    # STIX-object-construction time -- producing two SCOs sharing one
    # deterministic STIX id in the exported bundle. This is checked
    # separately from `value_to_sco` (which stays keyed by the raw value, as
    # every other caller of this function's return value expects) so a raw
    # form that turns out to be a duplicate under its canonical form still
    # resolves to the one real SCO instead of silently resolving to nothing.
    canonical_to_sco: dict[str, object] = {}

    def _record(entity: RawEntity, outcome: str, obj=None, reason: str | None = None) -> None:
        if ledger is not None and entity.entity_type in _OBSERVABLE_IOC_TYPES:
            ledger.entity(entity.value, entity.entity_type.value, outcome, obj=obj, reason=reason)

    # #1263: the case-folded spelling of a URL, kept as a fallback alias (see
    # below) so a lookup whose path case no entity carries still resolves as before.
    folded_aliases: dict[str, object] = {}

    def _index_value(key: str, value: str, sco) -> None:
        value_to_sco.setdefault(key, sco)
        folded = value.lower()
        if folded != key:
            folded_aliases.setdefault(folded, sco)

    # (entity type, normalized value) -> the SCO built for it: the identity of
    # an observable.  Two entities of different types sharing a value (a file
    # and a mutex named svchost.exe) are two observables (#289).
    typed: dict[tuple[str, str], object] = {}
    pairs: list[tuple[RawEntity, object]] = []
    first_value: dict[tuple[str, str], set[str]] = {}    # obs key -> spellings seen

    for entity in entities:
        # #1263: a URL is keyed by its `_url_key` form, so two URLs differing
        # only in the path's case get two entries; the case-folded spelling is
        # kept as a fallback alias (below) for lookups no entity's case matches.
        key = _value_index_key(entity)
        obs_key = _observable_key(entity)
        # Skip observables already mapped — a caller that passes duplicate
        # entities (e.g. the CLI, which flattens overlapping chunks without
        # dedup) would otherwise append the same SCO twice, putting two objects
        # with an identical deterministic id into the bundle and Report.object_refs.
        if obs_key in typed:
            sco = typed[obs_key]
            # Another spelling (a registry hive, a URL host's case) is the same
            # observable; the same spelling is the same value.
            reason = "same_value" if key in first_value.get(obs_key, ()) else "same_observable"
            first_value.setdefault(obs_key, set()).add(key)
            _record(entity, "merged", sco, reason)
            _index_value(key, entity.value, sco)
            pairs.append((entity, sco))
            continue
        canonical_key = _expand_registry_hive(entity.value).lower()
        if entity.entity_type == EntityType.URL and _schemeless_url_path(entity.value) is not None:
            # #1006: host+path without a scheme.  Its observable is the host's
            # domain-name SCO (a url SCO needs a scheme): the one the domain entity
            # already mapped, else built here and registered under the domain key so
            # that entity merges into it instead of shipping a duplicate SCO.
            host = _schemeless_host(entity.value)
            domain_key = (EntityType.DOMAIN.value, host)
            existed = domain_key in typed
            sco = typed.get(domain_key)
            if sco is None:
                sco = stix2.DomainName(value=host)
                scos.append(sco)
                typed[domain_key] = sco
                canonical_to_sco.setdefault(host, sco)
                if ledger is not None:
                    ledger.object(sco, "entity")
            typed[obs_key] = sco
            first_value[obs_key] = {key}
            _index_value(key, entity.value, sco)
            pairs.append((entity, sco))
            _record(entity, "merged" if existed else "emitted", sco,
                    reason="domain_path" if existed else None)
            continue
        if entity.entity_type == EntityType.NETWORK_TRAFFIC:
            sco = _network_traffic_sco(entity.value, scos, value_to_sco, canonical_to_sco, ledger, typed)
        else:
            sco = _entity_to_sco(entity)
        if sco is not None:
            scos.append(sco)
            typed[obs_key] = sco
            first_value[obs_key] = {key}
            _index_value(key, entity.value, sco)
            canonical_to_sco.setdefault(canonical_key, sco)
            pairs.append((entity, sco))
            _record(entity, "emitted", sco)
            if ledger is not None:
                ledger.object(sco, "entity")
        else:
            _record(entity, "dropped", reason=_no_sco_reason(entity))

    # #1263: register the case-folded aliases only after every case-distinct
    # key, so `https://h/Path` and `https://h/path` each keep their own entry
    # and the folded spelling stays a pure fallback.
    for folded, sco in folded_aliases.items():
        value_to_sco.setdefault(folded, sco)

    return scos, value_to_sco, pairs


def _no_sco_reason(entity: RawEntity) -> str:
    """The ledger reason for an observable `_entity_to_sco` gave no SCO."""
    if entity.entity_type == EntityType.NETWORK_TRAFFIC:
        return "no_traffic_endpoint"
    if entity.entity_type == EntityType.URL and not _is_uri(entity.value):
        return "not_a_uri"
    return "not_representable"


def _is_uri(value: str) -> bool:
    """True if `value` passes the `uri` format check Stage 5 runs on url.value.

    stix2.URL accepts any string, but the url schema declares `"format": "uri"`
    and stix2-validator checks it with this format checker (RFC 3986): a
    redacted "https://[REDACTED]/x.exe", a half-refanged "http://evil[.]com/"
    or a stray "%zz" made the whole bundle invalid at finalize.  Without
    rfc3986-validator installed the checker has no `uri` rule and lets
    everything through, as Stage 5 then does.
    """
    return Draft202012Validator.FORMAT_CHECKER.conforms(value, "uri")


# STIX 2.1 forbids abbreviated hives in windows-registry-key.key: the schema
# carries a "not" pattern on ^HKLM|HKCC|HKCR|HKCU|HKU (and lowercase). The
# hive must be spelled out in full, so expand it at the STIX boundary.
#
# The expansion deliberately does NOT happen in Stage 2: entity values have to
# stay findable in the displayed document text for click-to-locate to work, and
# "HKEY_LOCAL_MACHINE\..." appears nowhere in a report that wrote "HKLM\...".
_REGISTRY_HIVES = {
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKCC": "HKEY_CURRENT_CONFIG",
    "HKU": "HKEY_USERS",
}


def _expand_registry_hive(key: str) -> str:
    """
    Expand an abbreviated registry hive to its full STIX-compliant name.

    Only the hive is rewritten; the rest of the key is returned verbatim, case
    preserved.  Keys that already carry a full HKEY_* hive, keys with no
    backslash, and unknown hives are returned unchanged.
    """
    if not key:
        return key

    hive, sep, rest = key.partition("\\")
    if not sep:
        return key

    full_hive = _REGISTRY_HIVES.get(hive.upper())
    if full_hive:
        return f"{full_hive}\\{rest}"

    return key


def _entity_to_sco(entity: RawEntity):
    """Converts a single RawEntity to a STIX 2.1 SCO, or returns None."""
    try:
        t = entity.entity_type
        v = entity.value

        # ── Network observables ──────────────────────────────────────────────
        if t == EntityType.IPV4:
            # Guard for the entities that do not come from the Stage 2 regex (LLM,
            # baseline): stix2 builds the ipv4-addr without checking the value, and
            # ipaddress refuses a leading-zero octet ("010.20.30.40"), which inet_aton
            # would read as octal — such a value must not reach the bundle (#1226).
            # The IPv4 classes, not ip_address(): an IPv6 value is no ipv4-addr (#1674).
            import ipaddress
            try:
                if "/" in v:
                    ipaddress.IPv4Network(v, strict=False)
                else:
                    ipaddress.IPv4Address(v)
            except ValueError:
                logger.debug("non-canonical IPv4 refused at the STIX boundary: %r", v)
                return None
            return stix2.IPv4Address(value=v)
        if t == EntityType.IPV6:
            # The same guard, for a range too (#1385): "2001:db8::/129".
            import ipaddress
            try:
                if "/" in v:
                    ipaddress.IPv6Network(v, strict=False)
                else:
                    ipaddress.IPv6Address(v)
            except ValueError:
                logger.debug("invalid IPv6 refused at the STIX boundary: %r", v)
                return None
            return stix2.IPv6Address(value=v)
        if t == EntityType.DOMAIN:
            return stix2.DomainName(value=v)
        if t == EntityType.URL:
            # Dropped, not repaired: a redaction has no URL to recover, and a
            # rewritten value would be another IoC than the report's.
            return stix2.URL(value=v) if _is_uri(v) else None
        if t == EntityType.EMAIL:
            return stix2.EmailAddress(value=v)
        if t == EntityType.MAC_ADDR:
            return stix2.MACAddress(value=v)
        if t == EntityType.ASN:
            # Accept "AS12345", "as12345", or bare "12345".
            # removeprefix (not lstrip) — lstrip("AS") is a char-set strip that
            # would also eat leading A/S chars from any digits-less edge value.
            num_str = v.upper().removeprefix("AS").strip()
            if num_str.isdigit():
                return stix2.AutonomousSystem(number=int(num_str), name=v)
        # NETWORK_TRAFFIC is built by _network_traffic_sco (ADR-0069).

        # ── File / hash observables ──────────────────────────────────────────
        if t == EntityType.MD5:
            return stix2.File(hashes={"MD5": v})
        if t == EntityType.SHA1:
            return stix2.File(hashes={"SHA-1": v})
        if t == EntityType.SHA256:
            return stix2.File(hashes={"SHA-256": v})
        if t == EntityType.SHA512:
            return stix2.File(hashes={"SHA-512": v})
        if t == EntityType.FILE:
            return stix2.File(name=v)

        # ── System observables ───────────────────────────────────────────────
        if t == EntityType.REGISTRY_KEY:
            return stix2.WindowsRegistryKey(key=_expand_registry_hive(v))
        if t == EntityType.MUTEX:
            return stix2.Mutex(name=v)
        if t == EntityType.COMMAND_LINE:
            return stix2.Process(id=stix_ids.process_id(v), command_line=v)
        if t == EntityType.USER_ACCOUNT:
            return stix2.UserAccount(user_id=v)

    except Exception as exc:
        # The caller records the entity as dropped / not_representable; the
        # reason stix2 gave is only here.
        logger.debug("no SCO for %s %r: %s", entity.entity_type.value, entity.value, exc)
    return None


def _entity_to_sdo(entity: RawEntity):
    """
    Converts pipeline-detected entities whose entity_type maps to an SDO
    (Infrastructure, IntrusionSet, Location, Identity, Campaign, Incident).
    Returns None for types handled elsewhere (Malware, ThreatActor, etc.).
    """
    try:
        t = entity.entity_type
        v = entity.value

        if t == EntityType.INFRASTRUCTURE:
            infra_id = stix_ids.named_object_id("infrastructure", v)
            return stix2.Infrastructure(
                name=v,
                infrastructure_types=["unknown"],
                id=infra_id,
            )
        if t == EntityType.INTRUSION_SET:
            intrusion_id = stix_ids.named_object_id("intrusion-set", v)
            return stix2.IntrusionSet(name=v, id=intrusion_id)
        if t == EntityType.LOCATION:
            iso2 = _COUNTRY_ISO.get(v.strip().lower())
            if not iso2:
                # STIX 2.1 requires a Location to carry 'region', 'country', or
                # 'latitude'+'longitude' — a name-only Location always fails
                # that constraint. Skip rather than build one, same as the
                # targeted_countries loop above (~line 641) for the same reason.
                return None
            location_id = stix_ids.location_id(v)
            return stix2.Location(name=v, country=iso2, id=location_id)
        if t == EntityType.IDENTITY:
            identity_id = stix_ids.identity_id(v, "class")
            return stix2.Identity(name=v, identity_class="class", id=identity_id)
        if t == EntityType.CAMPAIGN:
            campaign_id = stix_ids.named_object_id("campaign", v)
            return stix2.Campaign(name=v, id=campaign_id)
        if t == EntityType.INCIDENT:
            incident_id = stix_ids.incident_id(v)
            return stix2.Incident(name=v, id=incident_id)

    except Exception as exc:
        # The caller records the entity as dropped; the reason stix2 gave is only here.
        logger.debug("no SDO for %s %r: %s", entity.entity_type.value, entity.value, exc)
    return None


def _escape_stix_value(v: str) -> str:
    """Escape single quotes and backslashes in a STIX pattern string value."""
    return v.replace("\\", "\\\\").replace("'", "\\'")


def _escape_stix_like(v: str) -> str:
    r"""Escape a value for a STIX 2.1 LIKE pattern (§9.6), on top of the string-
    literal escapes of `_escape_stix_value`: a raw `_` or `%` must not act as a
    wildcard, so it is emitted as `\_` / `\%` in the LIKE string value — i.e.
    `\\_` / `\\%` in the pattern text, because a STIX string literal lets only
    `\\` and `\'` follow a backslash (a raw `\_` in the pattern text does not
    parse; checked against stix2patterns).  LIKE patterns only: an `=` comparison
    takes `_`/`%` literally, so it must keep using `_escape_stix_value` alone."""
    return _escape_stix_value(
        v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))


def _markdown_filename(name: str) -> str:
    """A file name in a description that is rendered as Markdown: escaped as
    report_markdown.py does, except an underscore between two letters or digits,
    which cannot mark emphasis, so that an ordinary name reads as it is."""
    pieces = escape_inline(collapse_whitespace(name)).split("\\_")
    out = pieces[0]
    for left, right in zip(pieces, pieces[1:], strict=False):
        out += ("_" if left[-1:].isalnum() and right[:1].isalnum() else "\\_") + right
    return out


def _schemeless_url_indicator_props(value: str, report_text: str, *,
                                    written: str | None = None,
                                    evidence_text: str | None = None,
                                    live: Callable[[], tuple] | None = None) -> dict:
    """Custom properties of the Indicator of a host+path written without a scheme
    (#1006): the form the report wrote (x_ctiparsor_written) and the sentence that
    holds it (x_evidence_text, the key relationships carry).  Empty dict for any
    other value.  `written`/`evidence_text` come from the Stage 2 entity when it is
    at hand; at finalize the DB rows carry neither, so both are re-derived from
    `report_text`."""
    if _schemeless_url_path(value) is None:
        return {}
    written = written or _written_form_in_report(report_text, value, live=live) or value
    citation = evidence_text or _citation_in_report(report_text, value)
    props: dict = {"allow_custom": True, "x_ctiparsor_written": written}
    if citation:
        props["x_evidence_text"] = citation
    return props


def _live_report(report_text: str) -> tuple:
    """(the refanged report in lower case, the offset in `report_text` of each of its characters)."""
    from pipeline.stage2_extraction import refang_with_offsets
    refanged, offsets = refang_with_offsets(report_text)
    return refanged.lower(), offsets


def _written_form_in_report(report_text: str, value: str, *,
                            live: Callable[[], tuple] | None = None) -> str | None:
    """The form `report_text` writes `value` in (the inverse of refang), or None.
    `live` gives _live_report(report_text), computed once per build."""
    if not report_text:
        return None
    lowered, offsets = live() if live else _live_report(report_text)
    i = lowered.find(value.lower())
    if i == -1:
        return None
    j = i + len(value)
    return report_text[offsets[i]:offsets[j - 1] + 1]


def _holds_whole(text: str, value: str) -> bool:
    """Is `value` in `text`, not glued to a longer word or path segment?"""
    pos = text.find(value)
    while pos != -1:
        if not glued_to_a_word(text, pos, pos + len(value)):
            return True
        pos = text.find(value, pos + 1)
    return False


def _citation_in_report(report_text: str, value: str) -> str | None:
    """The sentence of `report_text` that writes `value`, as written, or None.  One that
    writes it with the same case comes first: a path's case counts (#1421).  "h.com/a" is
    not in a sentence that only writes "h.com/ab"."""
    if not report_text:
        return None
    from pipeline.stage2_extraction import refang
    folded: str | None = None
    for sentence in _split_evidence_sentences(report_text):
        plain = refang(sentence)
        if _holds_whole(plain, value):
            return sentence
        if folded is None and _holds_whole(plain.lower(), value.lower()):
            folded = sentence
    return folded


def _set_sco_indicator(sco_id_to_indicator: dict, sco_id: str, indicator, schemeless: bool) -> None:
    """sco_id -> its Indicator.  A host+path without a scheme shares its host's
    domain-name SCO (#1006): the domain's own Indicator keeps the routing, the LIKE
    one is registered only when the SCO has none yet."""
    if schemeless:
        sco_id_to_indicator.setdefault(sco_id, indicator)
    else:
        sco_id_to_indicator[sco_id] = indicator


def _address_operator(value: str) -> str:
    """The comparison an IP pattern needs: a range (CIDR) matches the addresses in it with
    ISSUBSET, where `=` would match only an object whose value is the range itself (#1385)."""
    return "ISSUBSET" if "/" in value else "="


def _build_stix_pattern(ioc_value: str, sco) -> str | None:
    """Builds a STIX 2.1 pattern string from a SCO object."""
    sco_type = sco.get("type", "") if hasattr(sco, "get") else ""
    esc = _escape_stix_value(ioc_value)

    if sco_type == "domain-name" and _schemeless_url_path(ioc_value) is not None:
        # #1006: the value is a host+path written without a scheme, paired with its
        # host's domain-name SCO (a domain value never holds a "/", so this branch
        # is that case alone).  A url SCO would need a scheme — Stage 4 refuses
        # not_a_uri and Stage 5 the uri format — so the pattern matches the URL by
        # its shape: any scheme, this host, this path.  No scheme is invented.
        host, _, path = ioc_value.partition("/")
        # #1200: the host+path's own `_` and `%` are LIKE wildcards — escape them
        # (_escape_stix_like, STIX 2.1 §9.6 `\_` `\%`) so the path matches
        # literally.  The leading and trailing `%` stay on purpose: the report
        # named a host+path, not a whole URL, so the pattern is deliberately a
        # prefix match (a query string `gate.php?id=2` or a sub-path of the named
        # resource still matches); only the path's own wildcards are escaped.
        return f"[url:value LIKE '%://{_escape_stix_like(host.lower() + '/' + path)}%']"
    if sco_type == "ipv4-addr":
        return f"[ipv4-addr:value {_address_operator(ioc_value)} '{esc}']"
    elif sco_type == "ipv6-addr":
        return f"[ipv6-addr:value {_address_operator(ioc_value)} '{esc}']"
    elif sco_type == "domain-name":
        return f"[domain-name:value = '{esc}']"
    elif sco_type == "url":
        return f"[url:value = '{esc}']"
    elif sco_type == "email-addr":
        return f"[email-addr:value = '{esc}']"
    elif sco_type == "mac-addr":
        return f"[mac-addr:value = '{esc}']"
    elif sco_type == "autonomous-system":
        # Pattern uses the integer number, not the string.
        # removeprefix (not lstrip) — see _entity_to_sco for the rationale.
        num_str = ioc_value.upper().removeprefix("AS").strip()
        if num_str.isdigit():
            return f"[autonomous-system:number = {num_str}]"
    elif sco_type == "windows-registry-key":
        # Expand before escaping so the pattern matches the SCO's own key.
        expanded = _escape_stix_value(_expand_registry_hive(ioc_value))
        return f"[windows-registry-key:key = '{expanded}']"
    elif sco_type == "mutex":
        return f"[mutex:name = '{esc}']"
    elif sco_type == "process":
        return f"[process:command_line = '{esc}']"
    elif sco_type == "user-account":
        return f"[user-account:user_id = '{esc}']"
    elif sco_type == "network-traffic":
        # A pattern is what keeps ADR-0041's "route through the Indicator, or
        # drop" rule from dropping every network-traffic relationship.  It
        # names the destination and port the descriptor states (ADR-0069), and
        # the protocols it names: "tcp/443" and "udp/443" to one host are two
        # flows, two Indicators (#365).  The network layer is the destination's
        # address type, already named by dst_ref, so it is not repeated.
        d = parse_network_traffic(ioc_value)
        if d is not None:
            terms = [f"network-traffic:dst_ref.value = '{_escape_stix_value(d.host)}'"]
            if d.port is not None:
                terms.append(f"network-traffic:dst_port = {d.port}")
            terms += [f"network-traffic:protocols[*] = '{p}'"
                      for p in sorted(d.protocols) if p not in ("ipv4", "ipv6")]
            return "[" + " AND ".join(terms) + "]"
    elif sco_type == "file":
        hashes = sco.get("hashes", {})
        if hashes:
            if "SHA-256" in hashes:
                return f"[file:hashes.'SHA-256' = '{_escape_stix_value(hashes['SHA-256'])}']"
            elif "SHA-1" in hashes:
                return f"[file:hashes.'SHA-1' = '{_escape_stix_value(hashes['SHA-1'])}']"
            elif "MD5" in hashes:
                return f"[file:hashes.MD5 = '{_escape_stix_value(hashes['MD5'])}']"
            elif "SHA-512" in hashes:
                return f"[file:hashes.'SHA-512' = '{_escape_stix_value(hashes['SHA-512'])}']"
        # Named file without hashes
        name = (sco.get("name") or "").strip()
        if name:
            return f"[file:name = '{_escape_stix_value(name)}']"
    return None


# ---------------------------------------------------------------------------
# ADR-0042 — detection rules embedded verbatim in a report become Indicators
# ---------------------------------------------------------------------------

_NET_RULE_ACTIONS = ("alert", "drop", "reject", "pass", "log")
# PY_WHITESPACE, not `\s`, which RE2 keeps to ASCII: a next rule that opens with
# "title\xa0:" must still end the one before, or the two ship as one pattern.
_RE_SIGMA_TITLE = compile_pattern(r"(?m)^title[" + PY_WHITESPACE + "]*:[" + PY_WHITESPACE + "]*[^"
                                  + PY_WHITESPACE + "]")
_RE_SIGMA_NEXT_TITLE = compile_pattern(r"^title[" + PY_WHITESPACE + "]*:")
# The same, over the whole text: every line a candidate ends before.
_RE_SIGMA_TITLE_LINE = compile_pattern(r"(?m)^title[" + PY_WHITESPACE.replace("\n", "") + "]*:")


def _add_embedded_rule_indicator(
    stix_objects: list,
    name_to_stix: _NameIndex,
    seen_ids: set,
    *,
    pattern_type: str,
    pattern: str,
    title: str,
    llm_result,
    pol_index,
    seen_rel_keys: set,
    valid_from: datetime | None = None,
    valid_from_basis: str | None = None,
    ledger: MappingLedger | None = None,
    ledger_info: dict | None = None,
) -> None:
    """
    Create an Indicator SDO for a detection rule found verbatim in the report
    text, and link it to an already-extracted malware/tool whose name appears
    inside the rule's own title (ADR-0042).

    Shared by all four embedded-rule formats (yara, suricata, snort, sigma) so
    the "create the Indicator, then auto-link it" logic exists once.
    `ledger_info` says how the shipped pattern differs from the quoted one
    (ADR-0067).  `valid_from` is the report's publication time — the same one
    the IoC Indicators carry (build time as the fallback, `_publication_time`),
    so a finalize of the same content produces the same bundle (#1219); None
    falls back to the wall clock of this call, for direct callers only.
    """
    rule_id = stix_ids.indicator_id(pattern)
    if rule_id in seen_ids:
        return
    seen_ids.add(rule_id)
    try:
        indicator = stix2.Indicator(
            name=f"{pattern_type.capitalize()} rule: {title}",
            pattern=pattern,
            pattern_type=pattern_type,
            valid_from=valid_from or datetime.now(timezone.utc),
            indicator_types=["malicious-activity"],
            id=rule_id,
        )
        stix_objects.append(indicator)
    except Exception as exc:
        logger.warning(f"[Stage 4] {pattern_type} rule {title!r} not built: {type(exc).__name__}: {exc}")
        if ledger is not None:
            ledger.left_out(rule_id, "object", "build_failed", name=f"{pattern_type.capitalize()} rule: {title}",
                            error=f"{type(exc).__name__}: {exc}", **(ledger_info or {}))
        return
    if ledger is not None:
        ledger.object(indicator, "embedded_rule", pattern_type=pattern_type, title=title,
                      valid_from_basis=valid_from_basis, **(ledger_info or {}))

    # A minimum length guard keeps a short tool name (e.g. "RDP", "SMB") from
    # matching a coincidental substring of an unrelated rule title.
    # A name listed as both a malware and a tool indicates both objects.
    for candidate_name, wanted_type in (
        *((n, "malware") for n in llm_result.malware_families),
        *((n, "tool") for n in llm_result.tools),
    ):
        if len(candidate_name) < 4:
            continue
        if candidate_name.lower() not in title.lower():
            continue
        target = name_to_stix.of_type(candidate_name.lower(), wanted_type)
        if target is None:
            continue
        rel = _add_relationship(
            stix_objects, indicator, "indicates", target,
            # ADR-0134 (#934): the rule title names the object, the report does
            # not state the link — capped below the auto-accept tier.
            confidence=cap_confidence(0.9, "rule_title"), pol_index=pol_index, seen=seen_rel_keys,
            custom=_EV_OBSERVED, ledger=ledger,
        )
        if rel is not None and ledger is not None:
            ledger.object(rel, "embedded_rule_title", title=title, name=candidate_name)


_MAX_EMBEDDED_RULES = 500     # quoted rules checked per report
_RULE_LIMIT = "rule_limit_reached"
# Characters handed to the YAML parser for all the Sigma candidates of a report.  A
# candidate is parsed up to 60 times, and a parse costs up to about 6 µs a character.
_MAX_SIGMA_YAML_CHARS = 4_000_000


def _find_embedded_net_rules(report_text: str) -> list[tuple[str, str, str]]:
    """
    Find Suricata/Snort rules embedded verbatim in report text (ADR-0042).

    Suricata and Snort share the same one-line rule syntax; nothing in this
    project can tell them apart without an explicit hint, so a rule is typed
    "snort" only when that word appears in the 200 characters immediately
    before it in the report, and "suricata" otherwise.

    Returns a list of (pattern_type, rule_line, title) tuples. title comes
    from the rule's own msg option, falling back to its sid, then a
    truncated prefix of the line.
    """
    results: list[tuple[str, str, str]] = []
    # Tracks how far into report_text the scan has already consumed, so
    # `find()` locates THIS line's occurrence and not always the first one --
    # a report that embeds the same rule text twice (e.g. once under a
    # "Snort rules" heading and again under "Suricata rules") used to have
    # every duplicate silently inherit the first occurrence's 200-char
    # context, and therefore its dialect label.
    cursor = 0
    for line in report_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.split(None, 1)[0].lower() not in _NET_RULE_ACTIONS:
            continue
        if not rule_header(stripped):
            continue
        body = rule_body(stripped)
        if body is None:
            continue
        opts = dict(parse_options(body))
        msg = opts.get("msg", "").strip()
        if len(msg) >= 2 and msg[0] == '"' and msg[-1] == '"':
            msg = msg[1:-1]
        sid = opts.get("sid", "").strip()
        title = msg if msg else (f"sid {sid}" if sid else stripped[:60])
        offset = report_text.find(stripped, cursor)
        if offset != -1:
            cursor = offset + len(stripped)
        context_before = report_text[max(0, offset - 200):offset].lower() if offset != -1 else ""
        pattern_type = "snort" if "snort" in context_before else "suricata"
        results.append((pattern_type, stripped, title))
    return results


def _find_embedded_sigma_rules(report_text: str) -> list[tuple[str, dict]]:
    """
    Find Sigma rules embedded verbatim in report text (ADR-0042).

    Best-effort: unlike YARA's braces or Suricata's one-line format, Sigma
    (YAML) has no delimiter that survives being embedded in prose. A
    candidate span is grown from each "title:" line to the next "title:" (a
    second rule) or the end of the text, then shrunk from its end one line at
    a time until it parses as YAML with the same title+detection shape
    SigmaAdapter itself requires. A candidate that never parses that way
    yields nothing, rather than a guess.

    Returns a list of (yaml_text, parsed_doc) tuples.
    """
    return _scan_embedded_sigma_rules(report_text)[0]


def _scan_embedded_sigma_rules(report_text: str, *, limit: int | None = None,
                               ) -> tuple[list[tuple[str, dict]], list[tuple[str, str]]]:
    """
    The scan behind _find_embedded_sigma_rules, which also says what it gave up
    on (#997).

    Returns (rules, skipped): rules as _find_embedded_sigma_rules returns them,
    and skipped as (title, reason) pairs, the title being the rule's `title:`
    line.  Reasons: "sigma_rule_end_not_found" (the window ran out before the
    rule did), "sigma_rule_invalid_yaml" (no reduction of the candidate parses
    with title and detection).  `limit` bounds the candidates parsed, and
    _MAX_SIGMA_YAML_CHARS what they hand to the parser; the ones beyond either
    are skipped as "rule_limit_reached".
    """
    results: list[tuple[str, dict]] = []
    skipped: list[tuple[str, str]] = []
    # Bounding how far a candidate can extend keeps this O(matches x cap)
    # instead of O(matches x document length): slicing report_text[m.start():]
    # to the END of the document on every match, before even looking for the
    # next "title:" line, made a report with many short "title:" lines (a
    # multi-hundred-KB text file is enough) cost O(n^2) -- a self-inflicted
    # CPU-exhaustion DoS independent of any regex backtracking. The cap is a
    # constant, not a fraction of document length, so raising it doesn't
    # reintroduce the quadratic blowup -- it only lowers how often a genuinely
    # oversized rule (a long file-hash/path allowlist) gets caught by the
    # guard below instead of parsed.
    _MAX_CANDIDATE_CHARS = 200_000
    examined = parsed_chars = 0
    # Found once: splitting a whole window for each "title:" line cost its size each time.
    boundaries = [b.start() for b in _RE_SIGMA_TITLE_LINE.finditer(report_text)]
    for m in _RE_SIGMA_TITLE.finditer(report_text):
        window_end = min(m.start() + _MAX_CANDIDATE_CHARS, len(report_text))
        k = bisect_right(boundaries, m.start())
        found_boundary = k < len(boundaries) and boundaries[k] < window_end
        lines = report_text[m.start():boundaries[k] if found_boundary else window_end].split("\n")
        if found_boundary:
            lines.pop()         # the empty text before the next "title:" line
        end_idx = len(lines)
        if window_end < len(report_text) and not found_boundary:
            # The window ran out before finding either the next rule or the
            # document's end: where this rule actually stops is unknown, and
            # parsing a truncated prefix risks exporting a corrupted,
            # incomplete rule as if it were complete. Best-effort, per this
            # function's own contract -- skip rather than guess.
            skipped.append((_sigma_title_line(lines[0]), "sigma_rule_end_not_found"))
            continue
        # A candidate that never says "detection" cannot parse to a rule: it is not parsed
        # and does not count against the limit.
        if not any("detection" in ln for ln in lines[:end_idx]):
            continue
        if limit is not None and examined >= limit:
            skipped.append((_sigma_title_line(lines[0]), _RULE_LIMIT))
            continue
        examined += 1
        parsed = out_of_budget = False
        for shrink in range(min(end_idx, 60)):
            candidate = "\n".join(lines[:end_idx - shrink]).strip()
            if not candidate:
                break
            if parsed_chars + len(candidate) > _MAX_SIGMA_YAML_CHARS:
                out_of_budget = True
                break
            parsed_chars += len(candidate)
            try:
                doc = yaml.safe_load(candidate)
            except yaml.YAMLError:
                continue
            if isinstance(doc, dict) and "title" in doc and "detection" in doc:
                results.append((candidate, doc))
                parsed = True
                break
        if out_of_budget:
            skipped.append((_sigma_title_line(lines[0]), _RULE_LIMIT))
            continue
        # A `title:` line in prose with no `detection:` block is no rule given up
        # on, only a word: the ledger records the candidates that were rules.
        if not parsed and any(ln.lstrip().startswith("detection:") for ln in lines[:end_idx]):
            skipped.append((_sigma_title_line(lines[0]), "sigma_rule_invalid_yaml"))
    return results, skipped


def _sigma_title_line(line: str) -> str:
    """The value of a `title:` line, quotes removed: what a skipped rule is called in the ledger."""
    return line.split(":", 1)[1].strip().strip("'\"")


def _pin_edge_key(src_obj, verb: str, tgt_obj) -> tuple[str, str, str] | None:
    """Compute the deduplication key a pinned edge would get, without emitting.

    Mirrors exactly what _add_relationship does when called with pol_index=None:
    validate the verb, downgrade it to 'related-to' when the (source-type →
    target-type) pair does not suggest it, then key on
    (source_id, final_verb, target_id).

    Returns None when the pair can never produce an edge (missing id, self-pair).

    Extracted so the counting pass and the emitting pass of
    _materialise_pinned_edges cannot drift apart: budgeting needs each rule's
    demand *before* anything is emitted, and re-deriving that test separately
    would diverge the first time either side changed.
    """
    if not hasattr(src_obj, "id") or not hasattr(tgt_obj, "id"):
        return None
    if src_obj.id == tgt_obj.id:
        return None

    final_verb = verb if verb in VALID_REL_TYPES else "related-to"
    if not rel_is_allowed(
        getattr(src_obj, "type", ""), final_verb, getattr(tgt_obj, "type", "")
    ):
        final_verb = "related-to"

    return (src_obj.id, final_verb, tgt_obj.id)


def _fair_share(demands: list[int], budget: int) -> list[int]:
    """Split `budget` across `demands` by max-min fair share (water-filling).

    Returns a list the same length and order as `demands`, where each grant is
    at most its demand and the total is at most the budget.

    Rules are served in ASCENDING demand order, each taking at most an equal
    share of what remains.  That ordering is the point: a small rule is always
    served in full and its unspent share flows to the larger ones, so two rules
    that both exceed their share are truncated to the same number instead of by
    their rank in the policy array.  Pure and deterministic — the same policy
    over the same job must rebuild the same bundle.
    """
    if budget <= 0 or not demands:
        return [0] * len(demands)

    grants = [0] * len(demands)
    # Process indices by ASCENDING demand; break ties by ascending index.
    order = sorted(range(len(demands)), key=lambda i: (demands[i], i))
    remaining = budget
    left = len(order)
    for pos, i in enumerate(order):
        share = remaining // (left - pos)      # equal share of what is left
        grant = min(demands[i], share)
        grants[i] = grant
        remaining -= grant

    # Leftover pass: hand out the remaining units one at a time, in the same
    # order, to rules that are still unsatisfied.  Needed when
    # budget < len(demands) (otherwise share == 0 everywhere and every grant is
    # zero), and to recover the units lost to integer division.
    while remaining > 0:
        progressed = False
        for i in order:
            if remaining == 0:
                break
            if grants[i] < demands[i]:
                grants[i] += 1
                remaining -= 1
                progressed = True
        if not progressed:
            break

    return grants


# Object types whose identity is produced by ATT&CK mapping rather than by a
# verbatim mention in the report, measured over the four stored bundles:
#
#   attack-pattern : MITRE name 74/304 (24.3%) · external_id 51/304 (16.8%)
#   course-of-action:                       0/344 (0.0%)
#
# A textual co-occurrence gate cannot judge these objects, so pairs touching
# them are never gated (ADR-0027).  This is fail-open by doctrine, not an
# escape hatch: their evidence comes from the scored extraction stages
# (ADR-0011, ADR-0023), and a proximity heuristic is the wrong instrument to
# re-judge it with.
_UNANCHORABLE_TYPES: frozenset[str] = frozenset({
    "attack-pattern",
    "course-of-action",
})

# Sentence terminators used to window the report text.  Deliberately crude:
# the window is 3 sentences wide, so a missed split costs proximity, never
# correctness.
_SENTENCE_SPLIT_RE = compile_pattern(r"(?<=[.!?])\s+|\n{2,}")

# Literals inside a STIX pattern: [domain-name:value = 'evil.com'] and
# [autonomous-system:number = 1234].  An Indicator's `name` is
# "Indicator: evil.com", which never appears in prose (0/136 measured), while
# its pattern values do (131/136, 96.3%) — so the pattern is its anchor.
_PATTERN_NUM_RE = compile_pattern(r"=\s*([0-9]+)\s*\]")


def _pattern_strings(pattern: str) -> list[str]:
    """The quoted literals of a STIX pattern, escapes left in: what
    `re.findall(r"'((?:[^'\\]|\\.)*)'", pattern)` returns, in one pass.  The
    regex retried from every escaped quote after a literal that never closes —
    quadratic under backtracking `re` (no re2) on a value full of `\\'`."""
    found: list[str] = []
    n = len(pattern)
    i = pattern.find("'")
    while i != -1:
        j = i + 1
        while j < n and pattern[j] != "'":
            if pattern[j] == "\\":
                if j + 1 == n or pattern[j + 1] == "\n":
                    break                     # `\\.` cannot take it: no literal here
                j += 1
            j += 1
        if j < n and pattern[j] == "'":
            found.append(pattern[i + 1:j])
            i = pattern.find("'", j + 1)
        else:
            # Every quote between i and j was escaped, and the regex, started
            # there, would have ended at the same j: none of them opens one.
            i = pattern.find("'", j)
    return found


def _evidence_terms(obj: object) -> list[str]:
    """Return strings that identify `obj` in report text; empty if unanchorable."""
    otype = _field(obj, "type")
    if not otype:
        return []
    if otype in _UNANCHORABLE_TYPES:
        return []

    if otype == "indicator":
        pattern = _field(obj, "pattern")
        if not isinstance(pattern, str):
            return []
        terms: list[str] = []
        terms.extend(_pattern_strings(pattern))
        terms.extend(_PATTERN_NUM_RE.findall(pattern))
        cleaned: list[str] = []
        for t in terms:
            t = t.replace("\\'", "'").replace("\\\\", "\\")
            t = t.strip()
            if len(t) >= 3:
                cleaned.append(t)
        # Deduplicate preserving order
        seen: set[str] = set()
        result: list[str] = []
        for t in cleaned:
            if t not in seen:
                seen.add(t)
                result.append(t)
        return result

    # Non-indicator path
    raw_terms: list[str] = []
    name = _field(obj, "name")
    if isinstance(name, str):
        raw_terms.append(name)
    value = _field(obj, "value")
    if isinstance(value, str):
        raw_terms.append(value)
    aliases = _field(obj, "aliases")
    if isinstance(aliases, list):
        for a in aliases:
            if isinstance(a, str):
                raw_terms.append(a)
    hashes = _field(obj, "hashes")
    if isinstance(hashes, dict):
        for v in hashes.values():
            if isinstance(v, str):
                raw_terms.append(v)

    cleaned = []
    for t in raw_terms:
        t = t.strip()
        if len(t) >= 3:
            cleaned.append(t)

    seen = set()
    result = []
    for t in cleaned:
        if t not in seen:
            seen.add(t)
            result.append(t)
    return result


def _split_evidence_sentences(text: str) -> list[str]:
    """Split text into sentences, discarding empty fragments."""
    if not isinstance(text, str) or not text:
        return []
    parts = _SENTENCE_SPLIT_RE.split(text)
    return [p for p in (s.strip() for s in parts) if p]


def _build_sentence_index(objects: list, sentences: list[str]) -> dict[str, set[int]]:
    """Build inverse index: object id -> set of sentence indices where its terms appear."""
    lowered = [s.lower() for s in sentences]
    index: dict[str, set[int]] = {}
    for obj in objects:
        oid = _field(obj, "id")
        if not isinstance(oid, str):
            continue
        terms = _evidence_terms(obj)
        if not terms:
            continue
        lowered_terms = [t.lower() for t in terms]
        hits: set[int] = set()
        for i, s in enumerate(lowered):
            if any(t in s for t in lowered_terms):
                hits.add(i)
        if hits:
            index[oid] = hits
    return index


def _pair_is_grounded(
    src_obj: object,
    tgt_obj: object,
    index: dict[str, set[int]],
    window: int,
) -> tuple[bool, str]:
    """Decide if a pair can be materialised; return (ok, anchor_label)."""
    src_type = _field(src_obj, "type")
    tgt_type = _field(tgt_obj, "type")
    if src_type in _UNANCHORABLE_TYPES or tgt_type in _UNANCHORABLE_TYPES:
        return (True, "unanchorable")
    if not index:
        return (True, "unanchorable")

    src_id = _field(src_obj, "id")
    tgt_id = _field(tgt_obj, "id")
    if not isinstance(src_id, str) or not isinstance(tgt_id, str):
        return (True, "unanchorable")
    if src_id not in index or tgt_id not in index:
        return (True, "unanchorable")

    a = index[src_id]
    b = index[tgt_id]

    # Cosentence check via set intersection
    if a & b:
        return (True, "cosentence")

    # Minimum distance via two-pointer on sorted lists
    sa = sorted(a)
    sb = sorted(b)
    min_dist = float("inf")
    i = 0
    j = 0
    while i < len(sa) and j < len(sb):
        d = abs(sa[i] - sb[j])
        if d < min_dist:
            min_dist = d
        if sa[i] < sb[j]:
            i += 1
        else:
            j += 1

    if min_dist <= window:
        return (True, f"window:{min_dist}")
    return (False, "")


def _materialise_pinned_edges(
    stix_objects: list,
    relationship_policy: dict | None,
    seen_rel_keys: set,
    report_text: str = "",
    sco_id_to_indicator: dict | None = None,
    forbidden: dict[tuple[str, str, str], str] | None = None,
    ledger: MappingLedger | None = None,
    downgrades: dict | None = None,
) -> PinStats:
    """Materialise policy-pinned edges under a per-rule budget (ADR-0026).

    Mutates `stix_objects` and `seen_rel_keys` in place and returns the per-rule
    accounting.  Three passes: collect each rule's candidate pairs, allocate the
    budget across them, then emit a prefix of each rule's candidate list.

    A pinned rule materialises the analyst's link model, not a claim the
    document made, so every edge carries x_evidence_label="assessed" (which
    fails the review-UI auto-accept gate) and x_policy_rule naming the rule —
    see ADR-0009 and ADR-0024.

    sco_id_to_indicator: optional map from an observable SCO's id to the
    Indicator built from it (ADR-0041). When given, a candidate pair with
    exactly one observable endpoint is redirected to route through that
    Indicator (dropped if none exists for it) before the edge key and evidence
    gate are computed — unless the rule's verb is one STIX lists for the direct
    pair (`malware communicates-with domain-name`, `malware drops file`,
    `infrastructure consists-of <SCO>`), which is pinned on the observable
    itself (ADR-0062). `None` (the default) disables this step entirely, unlike
    an empty dict, which would drop every such candidate — this file's own
    direct unit tests (test_pin_evidence.py, test_pin_budget.py) call this
    function without an Indicator graph behind their fake objects and must see
    today's unchanged behaviour.

    forbidden: (source_ref, relationship_type, target_ref) -> why that triple
    does not ship (an analyst rejected it, or it is held for review; ADR-0013,
    amendment 2026-10-26).  A pair the evidence gate lets through whose edge
    key is one is not pinned, costs no budget, and is listed in
    `PinStats.refused` (one the gate blocks stays counted as `blocked`).
    """
    # Guard: no policy, or the whole model is paused.
    if not relationship_policy or relationship_policy.get("global") == "auto":
        return PinStats()

    _max_pinned = relationship_policy.get("max_pinned_edges", 200)
    try:
        _max_pinned = int(_max_pinned)
    except (TypeError, ValueError):
        _max_pinned = 200
    if _max_pinned < 0:
        _max_pinned = 0

    mode = relationship_policy.get("pin_budget_mode", "fair-share")
    if mode not in ("fair-share", "sequential"):
        mode = "fair-share"

    _ev = relationship_policy.get("pin_evidence")
    if not isinstance(_ev, dict):
        _ev = {}
    ev_mode = _ev.get("mode", "cooccurrence")
    if ev_mode not in ("cooccurrence", "cartesian"):
        ev_mode = "cooccurrence"
    try:
        ev_window = int(_ev.get("window", 3))
    except (TypeError, ValueError):
        ev_window = 3
    if ev_window < 0:
        ev_window = 0

    # Snapshot the created SDOs/SCOs grouped by STIX type, taken before any
    # forced relationship is appended below.
    _type_to_objs: dict[str, list] = {}
    for _obj in stix_objects:
        _otype = _obj.get("type") if hasattr(_obj, "get") else getattr(_obj, "type", None)
        if _otype in ("relationship", "report") or _otype is None:
            continue
        _type_to_objs.setdefault(_otype, []).append(_obj)

    sentences = _split_evidence_sentences(report_text) if ev_mode == "cooccurrence" else []
    ev_index = _build_sentence_index(stix_objects, sentences) if sentences else {}
    # No report text (the CLI path passes it optionally) means the gate cannot
    # judge anything, so it must not judge: every pair passes.
    gating = ev_mode == "cooccurrence" and bool(sentences)

    # --- Pass 1: collect candidates (emits nothing) ---
    # `claimed` accumulates ACROSS rules in policy order, so a rule duplicated
    # in the policy (the stored policy has one) does not double its demand.
    # Trade-off: a key claimed by a rule that is later truncated is not offered
    # to a subsequent rule.  That needs two rules on the same type pair whose
    # verbs both downgrade to 'related-to'; the alternative — claiming at emit
    # time — spends budget on calls that dedup into no-ops.
    plans: list[tuple[str, dict, list[tuple], int]] = []
    claimed: set[tuple[str, str, str]] = set()
    refused: list[dict] = []

    for _rule in relationship_policy.get("rules", []) or []:
        # The policy is operator-supplied JSON; a malformed entry here used to
        # abort the whole mapping stage.
        if not isinstance(_rule, dict):
            continue
        if _rule.get("mode") != "pin" or not _rule.get("enabled", True):
            continue
        _verb = (_rule.get("verb") or "").strip().lower()
        if _verb not in VALID_REL_TYPES:
            continue   # non-spec verb — don't force-create (matches _apply_policy)
        _src_type = _rule.get("src", "")
        _tgt_type = _rule.get("tgt", "")
        label = f"{_src_type} {_verb} {_tgt_type}"

        candidates: list[tuple] = []
        blocked = 0
        # ADR-0142: a rule naming threat-actor also pins the intrusion-set objects
        # (and vice versa) — the actor family is one for the policy too.
        _src_objs = list(_type_to_objs.get(_src_type, []))
        if _src_type in _POLICY_TYPE_PEER:
            _src_objs += _type_to_objs.get(_POLICY_TYPE_PEER[_src_type], [])
        _tgt_objs = list(_type_to_objs.get(_tgt_type, []))
        if _tgt_type in _POLICY_TYPE_PEER:
            _tgt_objs += _type_to_objs.get(_POLICY_TYPE_PEER[_tgt_type], [])
        for _s_obj in _src_objs:
            for _t_obj in _tgt_objs:
                if sco_id_to_indicator is not None:
                    _s_obj, _t_obj = _route_observables_through_indicators(
                        _s_obj, _verb, _t_obj, sco_id_to_indicator
                    )
                    if _s_obj is None or _t_obj is None:
                        continue
                key = _pin_edge_key(_s_obj, _verb, _t_obj)
                if key is None or key in seen_rel_keys or key in claimed:
                    continue
                anchor = "unchecked"
                if gating:
                    ok, anchor = _pair_is_grounded(_s_obj, _t_obj, ev_index, ev_window)
                    if not ok:
                        blocked += 1
                        continue
                reason = forbidden.get(key) if forbidden else None
                if reason is not None:
                    refused.append({"source_ref": key[0], "relationship_type": key[1],
                                    "target_ref": key[2], "rule": label, "reason": reason})
                    continue
                claimed.add(key)
                candidates.append((_s_obj, _verb, _t_obj, anchor))

        plans.append((label, _rule, candidates, blocked))

    # --- Pass 2: allocate the budget ---
    if mode == "sequential":
        grants: list[int] = []
        remaining_budget = _max_pinned
        for _, _, cands, _ in plans:
            grant = min(len(cands), remaining_budget)
            grants.append(grant)
            remaining_budget -= grant
    else:
        grants = _fair_share([len(c) for _, _, c, _ in plans], _max_pinned)

    # --- Pass 3: emit a prefix of each rule's candidates ---
    stats_rules: list[PinRuleStat] = []
    for idx, (label, _rule, candidates, blocked) in enumerate(plans):
        emitted = 0
        # Granted candidates stix2 refused.  The ledger records them as dropped
        # (#997); they are not also counted as cut by the budget below.
        refused_by_stix = 0
        for _s_obj, _verb, _t_obj, _anchor in candidates[:grants[idx]]:
            _before = len(stix_objects)
            _custom = {
                "x_evidence_label": "assessed",
                "x_policy_rule": label,
                "x_pin_evidence": _anchor,
            }
            _add_relationship(
                stix_objects, _s_obj, _verb, _t_obj,
                pol_index=None, seen=seen_rel_keys, custom=_custom, ledger=ledger,
                downgrades=downgrades,
            )
            if len(stix_objects) > _before:
                emitted += 1
            else:
                # Every pair here has ids, is not a self-pair and is not a duplicate
                # (checked above), so nothing but stix2 can have refused it.
                refused_by_stix += 1

        candidates_count = len(candidates)
        truncated = candidates_count - emitted - refused_by_stix
        stats_rules.append(PinRuleStat(
            rule=label,
            candidates=candidates_count,
            emitted=emitted,
            truncated=truncated,
            blocked=blocked,
        ))

        if blocked > 0:
            logger.info(
                "[Stage 4] policy-pin rule '%s': evidence gate blocked %d of %d "
                "candidate pairs (window %d)",
                label, blocked, blocked + candidates_count, ev_window,
            )

        if truncated > 0:
            logger.warning(
                "[Stage 4] policy-pin rule '%s' truncated: %d of %d candidate "
                "edges emitted (budget %d, mode %s); raise max_pinned_edges in "
                "the relationship policy to allow more.",
                label, emitted, candidates_count, _max_pinned, mode,
            )

    return PinStats(budget=_max_pinned, mode=mode, rules=stats_rules, refused=refused)


def _policy_rule(source, target, pol_index: dict) -> dict | None:
    """The rule of `pol_index` for this pair of types, pinned or not."""
    for key in _policy_pair_keys(getattr(source, "type", ""), getattr(target, "type", "")):
        rule = pol_index.get(key)
        if rule is not None:
            return rule
    return None


def _policy_pins(source, target, pol_index: dict) -> bool:
    """Does an enabled pinned rule set the verb of this pair?"""
    rule = _policy_rule(source, target, pol_index) if pol_index else None
    return bool(rule and rule.get("enabled", True) and rule.get("mode") == "pin"
                and rule.get("verb") in VALID_REL_TYPES)


def _apply_policy(
    rel_type: str,
    source,
    target,
    pol_index: dict,
) -> str:
    """
    Apply the relationship policy rule index to potentially override rel_type.

    pol_index is keyed by "src_stix_type>tgt_stix_type".  If a pinned, enabled
    rule is found for the (source.type, target.type) pair, its verb replaces the
    pipeline-inferred verb.  The final verb is always validated against
    VALID_REL_TYPES; invalid verbs fall back to "related-to".
    """
    if _policy_pins(source, target, pol_index):
        rule = _policy_rule(source, target, pol_index)
        rel_type = rule["verb"] if rule else rel_type
    return rel_type if rel_type in VALID_REL_TYPES else "related-to"


def _add_relationship(
    stix_objects: list,
    source,
    rel_type: str,
    target,
    confidence: float | None = None,
    pol_index: dict | None = None,
    seen: set | None = None,
    custom: dict | None = None,
    ledger: MappingLedger | None = None,
    downgrades: dict | None = None,
):
    """Appends a Relationship SRO if source and target have ids, and returns it
    (None when nothing was appended: no ids, a self-pair, a duplicate key, or
    a relationship stix2 refuses, which the ledger records as dropped, #997).

    pol_index: optional policy rule index (pre-computed in build_stix_bundle).
    When provided, a pinned rule for the (source.type, target.type) pair
    overrides the inferred rel_type.

    seen: optional shared set of (source_id, rel_type, target_id) keys used to
    deduplicate.  stix2.Relationship assigns a fresh random UUID on every call,
    so without this guard the same logical edge (e.g. actor --targets--> country)
    would appear multiple times in the bundle when its endpoints repeat.

    custom: optional STIX custom properties (x_ prefixed) merged into the
    relationship.  Passing any triggers allow_custom=True; passing none leaves
    the object byte-identical to before, so existing edges are unaffected.
    """
    if not hasattr(source, "id") or not hasattr(target, "id"):
        return None

    # Same self-pair refusal as `_pin_edge_key`, which mirrors this function:
    # without it the two drift, and the counting pass rejects a pinned edge the
    # emitting pass then writes.
    if source.id == target.id:
        return None

    # Apply policy override if available
    if pol_index:
        rel_type = _apply_policy(rel_type, source, target, pol_index)
    elif rel_type not in VALID_REL_TYPES:
        rel_type = "related-to"

    # STIX 2.1 best-practice: downgrade a verb that is not *suggested* for this
    # (source-type → target-type) pair to the universal 'related-to'.  Applies to
    # the targets/indicates/based-on helpers and to policy-forced edges alike;
    # `indicator based-on <SCO>` is the one documented exception (ADR-0061).
    # #977: the suggested fallback is tried first (beacons-to/exfiltrates-to
    # towards an observable → communicates-with); what still has none is
    # counted per type pair (#963) in `downgrades` when given.
    if not rel_is_allowed(getattr(source, "type", ""), rel_type, getattr(target, "type", "")):
        _fb, _ = _effective_verb(getattr(source, "type", ""), rel_type, getattr(target, "type", ""))
        if _fb != rel_type and rel_is_allowed(getattr(source, "type", ""), _fb, getattr(target, "type", "")):
            rel_type = _fb
        else:
            if downgrades is not None:
                _key = (getattr(source, "type", ""), rel_type, getattr(target, "type", ""))
                downgrades[_key] = downgrades.get(_key, 0) + 1
            rel_type = "related-to"

    if seen is not None:
        key = (source.id, rel_type, target.id)
        if key in seen:
            return None

    try:
        kwargs: dict = {
            "relationship_type": rel_type,
            "source_ref": source.id,
            "target_ref": target.id,
        }
        if confidence is not None:
            kwargs["confidence"] = max(0, min(100, round(confidence * 100)))
        if isinstance(custom, dict) and custom:
            kwargs.update(custom)
            kwargs["allow_custom"] = True
        rel = stix2.Relationship(**kwargs)
    except Exception as exc:
        logger.warning(f"[Stage 4] {rel_type} relationship not built between "
                       f"{getattr(source, 'id', source)} and {getattr(target, 'id', target)}: "
                       f"{type(exc).__name__}: {exc}")
        if ledger is not None:
            ledger.relationship_refused(source, rel_type, target, "stix2_refused",
                                        detail=str(exc)[:200])
        return None
    # #1238: the key joins `seen` only once the SRO exists.  A build stix2
    # refuses must not mark the triple seen: no SRO was written, and a later
    # row on the same triple would otherwise be "merged" into a null stix_id.
    if seen is not None:
        seen.add(key)
    stix_objects.append(rel)
    return rel
