""""#1262 — api/opencti_client.py read the singular `threat_actor_type` instead of
the STIX 2.1 plural `threat_actor_types` (models/schemas.py:398, STIX 2.1 §4.17):

  * `preview_entity_type` (api/opencti_client.py:726) never saw the plural key,
    so a `threat_actor_types: ["individual"]` actor was previewed as
    "Threat-Actor-Group";
  * `_mutation_for` (api/opencti_client.py:858) dropped the property entirely:
    the mutation input carried no `threat_actor_types` at all and the actor was
    always pushed through `threatActorGroupAdd`.

Pure unit tests on opencti_client — no database, no HTTP server.
"""
from __future__ import annotations

from api.opencti_client import (
    _THREAT_ACTOR_GROUP_ADD,
    _THREAT_ACTOR_INDIVIDUAL_ADD,
    _mutation_for,
    preview_entity_type,
)


def _actor(**extra) -> dict:
    obj = {
        "type": "threat-actor",
        "id": "threat-actor--00000000-0000-4000-8000-000000000001",
        "name": "Alice",
    }
    obj.update(extra)
    return obj


# ── preview_entity_type reads the plural key ─────────────────────────────────

def test_preview_individual_from_plural_types():
    assert preview_entity_type(_actor(threat_actor_types=["individual"])) == "Threat-Actor-Individual"


def test_preview_group_and_missing_property_stay_group():
    assert preview_entity_type(_actor(threat_actor_types=["group"])) == "Threat-Actor-Group"
    assert preview_entity_type(_actor()) == "Threat-Actor-Group"


def test_preview_invalid_types_value_is_not_a_string_or_list():
    assert preview_entity_type(_actor(threat_actor_types={"oops": 1})) is None


# ── _mutation_for forwards the plural key and picks the right mutation ───────

def test_mutation_individual_forwards_threat_actor_types():
    mutation, variables = _mutation_for(_actor(threat_actor_types=["individual"]))
    assert mutation == _THREAT_ACTOR_INDIVIDUAL_ADD
    assert variables["input"]["threat_actor_types"] == ["individual"]


def test_mutation_group_forwards_threat_actor_types():
    mutation, variables = _mutation_for(_actor(threat_actor_types=["group"]))
    assert mutation == _THREAT_ACTOR_GROUP_ADD
    assert variables["input"]["threat_actor_types"] == ["group"]


def test_mutation_without_types_has_no_key_and_uses_group_add():
    mutation, variables = _mutation_for(_actor())
    assert mutation == _THREAT_ACTOR_GROUP_ADD
    assert "threat_actor_types" not in variables["input"]


# ── Edge cases: bare string, mixed list, case ────────────────────────────────

def test_bare_string_type_is_one_element_not_characters():
    mutation, variables = _mutation_for(_actor(threat_actor_types="individual"))
    assert mutation == _THREAT_ACTOR_INDIVIDUAL_ADD
    assert variables["input"]["threat_actor_types"] == ["individual"]
    assert preview_entity_type(_actor(threat_actor_types="individual")) == "Threat-Actor-Individual"


def test_individual_wins_in_a_mixed_list_regardless_of_case():
    obj = _actor(threat_actor_types=["crime-syndicate", "Individual"])
    assert preview_entity_type(obj) == "Threat-Actor-Individual"
    mutation, variables = _mutation_for(obj)
    assert mutation == _THREAT_ACTOR_INDIVIDUAL_ADD
    assert variables["input"]["threat_actor_types"] == ["crime-syndicate", "Individual"]


# ── The legacy singular key still classifies (regression guard for #1092) ────

def test_legacy_singular_key_is_still_honoured():
    obj = _actor(threat_actor_type=["individual"])
    assert preview_entity_type(obj) == "Threat-Actor-Individual"
    mutation, variables = _mutation_for(obj)
    assert mutation == _THREAT_ACTOR_INDIVIDUAL_ADD
    assert variables["input"]["threat_actor_types"] == ["individual"]


def test_plural_key_wins_over_a_conflicting_singular_key():
    obj = _actor(threat_actor_type=["individual"], threat_actor_types=["group"])
    assert preview_entity_type(obj) == "Threat-Actor-Group"
    mutation, variables = _mutation_for(obj)
    assert mutation == _THREAT_ACTOR_GROUP_ADD
    assert variables["input"]["threat_actor_types"] == ["group"]
