"""Issue #1255 (P1): an intrusion-set must never carry non-STIX-2.1 properties.

`PROPERTIES_BY_STIX_TYPE["intrusion-set"]` used to copy the whole `threat-actor`
tuple, so a mention sentence like "advanced nation-state group whose director
acts as sponsor" wrote `threat_actor_types`, `sophistication` and `roles` onto
the intrusion-set.  None of those exist on STIX 2.1 `intrusion-set` (they belong
to `threat-actor` only): `stix2.v21.IntrusionSet(**d)` raises
`ExtraPropertiesError`, strict STIX 2.1 validation fails with `{401}` on each
of them — while Stage 5 (`strict=False`) still declared the bundle "validated".

Tests here:
- the guard: every property of `PROPERTIES_BY_STIX_TYPE[stix_type]` exists in
  the target `stix2.v21` class's `_properties` AND in the vendored STIX 2.1
  JSON schema of that type;
- the regression: an intrusion-set mentioned as "nation-state" emits only
  STIX 2.1 keys (plus the intentional `x_ctiparsor_citations`), parses with
  `stix2.v21.IntrusionSet`, and Stage 5 validates the bundle with no `{401}`
  other than the custom citations property;
- the controls: `threat-actor` keeps `threat_actor_types`/`sophistication`/
  `roles`, and `intrusion-set` keeps its own valid properties
  (`primary_motivation`, `secondary_motivations`, `resource_level`, `goals`).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import stix2.v21 as v21
from stix2validator import ValidationOptions, validate_instance

from models.schemas import (
    PROPERTIES_BY_STIX_TYPE,
    EntityType,
    RawEntity,
)
from pipeline.bundle_ledger import MappingLedger
from pipeline.object_properties import (
    CITATIONS_PROPERTY,
    parse_property_answer,
    property_question,
)
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage5_validation import VALIDATED, validate_bundle


@pytest.fixture(autouse=True)
def every_property_on(monkeypatch):
    """These tests are about how a value is written.  Without a published measure it is off by default (#975)."""
    from models.schemas import GOVERNED_PROPERTIES

    for prop in GOVERNED_PROPERTIES:
        monkeypatch.setenv(f"OBJECT_PROPERTY_{prop.upper()}", "true")



SCHEMAS_DIR = (Path(__file__).parent.parent / "pipeline" / "data"
               / "stix2_json_schemas" / "schemas")

#: The issue's reproduction sentence: lexicon hits on threat_actor_types
#: ("nation-state"), sophistication ("advanced") and roles ("director",
#: "sponsor") — plus primary_motivation ("financially motivated"), which IS a
#: valid intrusion-set property.
MENTION_1255 = (
    "APT99 is an advanced, financially motivated nation-state group "
    "whose director acts as sponsor."
)
REPORT_1255 = MENTION_1255 + " The group operates across many sectors."

INTRUSION_SET_ENTITY = RawEntity(value="APT99", entity_type=EntityType.INTRUSION_SET)


# ── helpers ───────────────────────────────────────────────────────────────────

def _build(text: str = REPORT_1255, *, raw=(INTRUSION_SET_ENTITY,), llm=None, infer=None):
    ledger = MappingLedger()
    bundle = build_stix_bundle(
        list(raw), llm or LLMEnrichmentResult(), "apt99",
        report_text=text, ledger=ledger, graph_completion=False,
        object_property_infer=infer,
    )
    return bundle


def _by_type(bundle, stix_type: str) -> list[dict]:
    return [json.loads(o.serialize()) for o in bundle.objects if o.type == stix_type]


def _schema_properties(stix_type: str) -> set[str]:
    """Every property name the vendored STIX 2.1 JSON schema of `stix_type`
    declares, walking allOf/anyOf/oneOf and local $refs (e.g. ../common/core.json
    and malware's oneOf that carries is_family)."""
    props: set[str] = set()
    seen: set[str] = set()

    def walk(node, base: Path):
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("."):
                target = Path(os.path.normpath(base / ref))
                if str(target) not in seen:
                    seen.add(str(target))
                    walk(json.loads(target.read_text()), target.parent)
                return
            props.update(node.get("properties", {}) or {})
            for comb in ("allOf", "anyOf", "oneOf"):
                for part in node.get(comb, []) or []:
                    walk(part, base)
        elif isinstance(node, list):
            for part in node:
                walk(part, base)

    root = SCHEMAS_DIR / "sdos" / f"{stix_type}.json"
    walk(json.loads(root.read_text()), root.parent)
    return props


def _strict_401_offenders(d: dict) -> list[str]:
    """The strict-mode `{401}` (custom property) errors that are NOT about the
    intentional `x_ctiparsor_citations` property."""
    result = validate_instance(d, ValidationOptions(version="2.1", strict=True))
    return [str(e) for e in result.errors
            if "{401}" in str(e) and CITATIONS_PROPERTY not in str(e)]


# ── the guard: governed properties exist on their target STIX 2.1 type ───────

def test_every_governed_property_exists_in_its_stix21_class_and_schema():
    for stix_type, props in PROPERTIES_BY_STIX_TYPE.items():
        cls = v21.OBJ_MAP[stix_type]
        schema_props = _schema_properties(stix_type)
        for prop in props:
            assert prop in cls._properties, \
                f"{stix_type}.{prop} is not a property of stix2.v21.{cls.__name__}"
            assert prop in schema_props, \
                f"{stix_type}.{prop} is not in the vendored STIX 2.1 JSON schema"


def test_intrusion_set_entry_lists_only_its_own_stix21_properties():
    assert set(PROPERTIES_BY_STIX_TYPE["intrusion-set"]) == {
        "primary_motivation", "secondary_motivations", "resource_level", "goals",
    }
    # threat-actor keeps the three threat-actor-only properties
    assert {"threat_actor_types", "sophistication", "roles"} \
        <= set(PROPERTIES_BY_STIX_TYPE["threat-actor"])


# ── the regression: intrusion-set + "nation-state" mention ────────────────────

def test_intrusion_set_emits_only_stix21_keys_and_validates():
    bundle = _build()
    sets = _by_type(bundle, "intrusion-set")
    assert sets, "the raw intrusion_set entity must become an intrusion-set SDO"
    d = sets[0]

    # no key outside the STIX 2.1 intrusion-set properties, except the
    # intentional custom citations property
    extra = sorted(set(d) - set(v21.IntrusionSet._properties) - {CITATIONS_PROPERTY})
    assert extra == [], f"non-STIX 2.1 keys written on the intrusion-set: {extra}"

    # the object parses with the stix2.v21 class (custom x_ properties aside)
    v21.IntrusionSet(**{k: v for k, v in d.items() if not k.startswith("x_")})

    # Stage 5 declares the whole bundle validated ...
    result = validate_bundle(bundle.serialize(), quiet=True)
    assert result.status == VALIDATED, result.errors

    # ... and strict STIX 2.1 validation raises {401} only for the intentional
    # x_ctiparsor_citations, never for a governed property
    offenders = _strict_401_offenders(d)
    assert offenders == [], offenders


def test_intrusion_set_keeps_its_own_valid_properties():
    bundle = _build()
    d = _by_type(bundle, "intrusion-set")[0]
    # "financially motivated" is a valid intrusion-set property: it still ships,
    # cited — the fix removes only threat-actor-only properties
    assert d["primary_motivation"] == "financial-gain"
    assert "financial-gain" in d[CITATIONS_PROPERTY]["primary_motivation"]
    # and it is accepted by the strict validator (no {401} on it)
    assert not any("primary_motivation" in e for e in _strict_401_offenders(d))


# ── the closed question (LLM tier) is per-type too ───────────────────────────

def test_question_and_answer_for_intrusion_set_exclude_threat_actor_only_props():
    _system, user = property_question("APT99", "intrusion-set", [REPORT_1255])
    assert "threat_actor_types" not in user
    assert "sophistication" not in user
    assert "roles" not in user
    assert "primary_motivation" in user and "goals" in user

    # even if the model answers them, they are not read for an intrusion-set
    sentence = MENTION_1255
    raw = json.dumps({
        "threat_actor_types": [{"value": "nation-state", "citation": sentence}],
        "sophistication": [{"value": "advanced", "citation": sentence}],
        "roles": [{"value": "director", "citation": sentence}],
        "primary_motivation": [{"value": "financial-gain", "citation": sentence}],
    })
    props, _counts = parse_property_answer(raw, "intrusion-set", REPORT_1255)
    assert "threat_actor_types" not in props
    assert "sophistication" not in props
    assert "roles" not in props
    assert props["primary_motivation"] == {"financial-gain": sentence}


# ── control: threat-actor keeps its own properties on the same text ───────────

def test_threat_actor_still_receives_threat_actor_types_sophistication_roles():
    bundle = _build(raw=[], llm=LLMEnrichmentResult(threat_actors=["APT99"]))
    actors = _by_type(bundle, "threat-actor")
    assert actors
    d = actors[0]
    assert d["threat_actor_types"] == ["nation-state"]
    assert d["sophistication"] == "advanced"
    assert {"director", "sponsor"} <= set(d["roles"])
    # all valid on threat-actor: no {401} besides the custom properties
    offenders = [e for e in _strict_401_offenders(d)
                 if not any(k in e for k in ("x_ctiparsor",))]
    assert offenders == [], offenders
    v21.ThreatActor(**{k: v for k, v in d.items() if not k.startswith("x_")})
