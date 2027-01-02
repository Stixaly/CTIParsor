# tests/test_issue_1873.py
"""#1873 — the OpenCTI push does not re-send the markings the platform ships, and
sends any other marking as the platform's own definition (ADR-0118, point 6).

The platform ships 5 TLP and 4 PAP markings under the ids CTIParsor emits
(`_KNOWN_MARKINGS`).  Re-sending one of them with markingDefinitionAdd could
overwrite the destination's own marking (its definition, order and colour), so a
push skips them.  Another marking-definition that states a level (the OASIS TLP 2.0
markings carry it in an extension) is sent with the platform's own type, text,
order and colour; one that cannot be read is refused, never sent half-read.

Pure unit tests on opencti_client: a loopback client whose `graphql` is a recorder.
"""
from __future__ import annotations

import json
import uuid

import pytest

from api.opencti_client import OpenCTIClient
from pipeline.baseline_stix import _KNOWN_MARKINGS
from pipeline.stage4_stix_mapping import TLP_LEVELS, _pap_marking, _tlp_marking

PAP_LEVELS = ("WHITE", "GREEN", "AMBER", "RED")

# The nine markings of the platform (5 TLP, 4 PAP), as OpenCTI ships them.
PLATFORM_MARKING_IDS = frozenset({
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",   # TLP:CLEAR
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",   # TLP:GREEN
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",   # TLP:AMBER
    "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",   # TLP:AMBER+STRICT
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",   # TLP:RED
    "marking-definition--4cdff7eb-acb8-543f-8573-829eb9fe8b34",   # PAP:CLEAR
    "marking-definition--89484dde-e3d2-547f-a6c6-d14824429eb1",   # PAP:GREEN
    "marking-definition--a6f20d4d-0360-59b6-ba22-3b48707828b1",   # PAP:AMBER
    "marking-definition--4e4e3b84-de45-53df-9d9b-b21207699fd8",   # PAP:RED
})
# Ids that exist nowhere: the client used to skip them, and OpenCTI never shipped them.
BOGUS_MARKING_IDS = frozenset({
    "marking-definition--613f2e26-407d-48c7-9e0b-5f0c4b2f8b1a",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5eb",
    "marking-definition--939a9414-2ddd-4d32-bb46-0c701a979dda",
})

TLP_2_0_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
# OASIS TLP 2.0: (id, level in tlp_2_0, the platform's text, order, colour)
OASIS_TLP_2_0 = [
    ("marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487", "clear", "TLP:CLEAR", 1, "#ffffff"),
    ("marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb", "green", "TLP:GREEN", 2, "#2e7d32"),
    ("marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421", "amber", "TLP:AMBER", 3, "#d84315"),
    ("marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003", "amber+strict", "TLP:AMBER+STRICT", 4, "#d84315"),
    ("marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1", "red", "TLP:RED", 5, "#c62828"),
]
# The fields a MarkingDefinitionAddInput carries (opencti.graphql of platform 7.260930.0).
ALLOWED_INPUT_FIELDS = frozenset({
    "stix_id", "update", "created", "modified",
    "definition_type", "definition", "x_opencti_order", "x_opencti_color",
})


@pytest.fixture()
def client(monkeypatch):
    """A client on loopback whose mutations are recorded, none sent; the destination holds no
    marking of ours."""
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    client = OpenCTIClient("http://127.0.0.1:8080", token="test-token")
    calls: list[tuple[str, dict]] = []

    def graphql(query, variables, **kwargs):
        if query.startswith("query"):
            return {"data": {"markingDefinition": None}}
        calls.append((query, variables))
        return {"data": {"markingDefinitionAdd": {"id": "ok-1"}}}

    monkeypatch.setattr(client, "graphql", graphql)
    return client, calls


def _push(client, *objects):
    bundle = {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000001873", "objects": list(objects)}
    return client.push_bundle(json.dumps(bundle).encode("utf-8"))


def _marking(**fields) -> dict:
    marking = {"type": "marking-definition", "spec_version": "2.1",
               "id": "marking-definition--00000000-0000-4000-8000-000000001873",
               "created": "2026-01-01T00:00:00.000Z"}
    marking.update(fields)
    return marking


def _oasis(marking_id: str, level: str) -> dict:
    return _marking(id=marking_id, definition_type="statement",
                    extensions={TLP_2_0_EXTENSION: {"extension_type": "property-extension", "tlp_2_0": level}})


def _identity(name: str, **fields) -> dict:
    identity = {"type": "identity", "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'ctiparsor-test/' + name)}",
                "name": name, "identity_class": "organization"}
    identity.update(fields)
    return identity


# ── The platform's own markings are skipped, whatever the level ──────────────

@pytest.mark.parametrize("level", TLP_LEVELS)
def test_a_tlp_marking_the_platform_ships_is_skipped(client, level):
    c, calls = client
    marking = json.loads(_tlp_marking(level).serialize())

    result = _push(c, marking)

    assert calls == []
    assert result["skipped"] == [{"id": marking["id"], "type": "marking-definition",
                                  "reason": "marking shipped by the platform"}]
    assert result["refused"] == [] and result["imported"] == []


@pytest.mark.parametrize("level", PAP_LEVELS)
def test_a_pap_marking_the_platform_ships_is_skipped(client, level):
    c, calls = client
    marking = json.loads(_pap_marking(level).serialize())

    result = _push(c, marking)

    assert calls == []
    assert result["skipped"] == [{"id": marking["id"], "type": "marking-definition",
                                  "reason": "marking shipped by the platform"}]
    assert result["refused"] == [] and result["imported"] == []


def test_the_platform_ships_exactly_nine_markings_and_the_bogus_ids_are_not_among_them():
    assert set(_KNOWN_MARKINGS) == PLATFORM_MARKING_IDS
    assert len(PLATFORM_MARKING_IDS) == 9
    assert not (BOGUS_MARKING_IDS & set(_KNOWN_MARKINGS))


# ── Another marking that states a level is sent as the platform's own ────────

@pytest.mark.parametrize("marking_id, level, text, order, color", OASIS_TLP_2_0)
def test_an_oasis_tlp_2_0_marking_is_sent_as_the_platform_marking(client, marking_id, level, text, order, color):
    c, calls = client
    marking = _oasis(marking_id, level)

    result = _push(c, marking)

    assert result["refused"] == [] and result["skipped"] == []
    assert len(calls) == 1
    inp = calls[0][1]["input"]
    assert inp["stix_id"] == marking_id
    assert inp["definition_type"] == "TLP"
    assert inp["definition"] == text
    assert inp["x_opencti_order"] == order
    assert inp["x_opencti_color"] == color


def test_a_statement_marking_is_sent_as_plain_text(client):
    c, calls = client
    marking = _marking(definition_type="statement", definition={"statement": "Internal use only, Acme Corp."})

    result = _push(c, marking)

    assert result["refused"] == []
    assert len(calls) == 1
    inp = calls[0][1]["input"]
    assert inp["definition_type"] == "statement"
    assert inp["definition"] == "Internal use only, Acme Corp."
    assert inp["x_opencti_order"] == 0
    assert "x_opencti_color" not in inp


@pytest.mark.parametrize("marking", [
    _marking(definition_type="statement", definition={"statement": "TLP:GREEN"}, name="PAP:AMBER"),
    _marking(definition_type="statement", definition={"statement": "PAP:GREEN"}, name="TLP:RED"),
], ids=["tlp-and-pap", "pap-and-tlp"])
def test_a_marking_stating_both_a_tlp_and_a_pap_is_refused_without_a_call(client, marking):
    c, calls = client

    result = _push(c, marking)

    assert calls == []
    assert result["imported"] == [] and result["skipped"] == []
    assert len(result["refused"]) == 1
    assert "cannot be read" in result["refused"][0]["error"]


def test_a_tlp_with_an_unreadable_level_is_refused_without_a_call(client):
    c, calls = client
    marking = _marking(definition_type="tlp", definition={"tlp": "purple"})

    result = _push(c, marking)

    assert calls == []
    assert result["imported"] == []
    assert len(result["refused"]) == 1 and "cannot be read" in result["refused"][0]["error"]


@pytest.mark.parametrize("fields", [
    {"definition_type": "statement", "definition": ["TLP:RED"], "name": 5},
    {"definition_type": ["statement"], "definition": "text", "name": None},
    {"definition_type": "statement", "definition": {"statement": 7}, "name": {"x": 1}},
], ids=["definition-list-name-int", "definition-type-list", "definition-not-a-mapping"])
def test_malformed_marking_fields_are_refused_without_an_exception(client, fields):
    c, calls = client

    result = _push(c, _marking(**fields))

    assert calls == []
    assert result["imported"] == []
    assert len(result["refused"]) == 1 and "cannot be read" in result["refused"][0]["error"]


def test_the_input_of_a_marking_holds_only_the_allowed_fields(client):
    c, calls = client
    noisy = _marking(definition_type="statement", definition={"statement": "Copyright Acme"},
                     created_by_ref="identity--00000000-0000-4000-8000-000000000001",
                     object_marking_refs=["marking-definition--00000000-0000-4000-8000-000000000002"],
                     labels=["x"], external_references=[{"source_name": "s", "url": "https://example.org"}, 1],
                     confidence=50, modified="2026-01-02T00:00:00.000Z")
    objects = [noisy, *(_oasis(marking_id, level) for marking_id, level, *_ in OASIS_TLP_2_0)]

    _push(c, *objects)

    assert len(calls) == len(objects)
    for _query, variables in calls:
        assert set(variables["input"]) <= ALLOWED_INPUT_FIELDS


# ── A marking that says more than its level is refused ───────────────────────

def test_a_level_marking_that_says_more_is_refused_without_a_call(client):
    c, calls = client
    marking = _marking(definition_type="statement", name="TLP:CLEAR",
                       definition={"statement": "Do not share outside the CERT"})

    result = _push(c, marking)

    assert calls == []
    assert result["imported"] == [] and len(result["refused"]) == 1
    assert result["refused"][0]["error"] == "the marking's level or definition cannot be read"


@pytest.mark.parametrize("statement, kind, text, order", [
    ("TLP:AMBER", "TLP", "TLP:AMBER", 3),
    ("PAP:AMBER", "PAP", "PAP:AMBER", 3),
])
def test_a_statement_that_is_only_a_level_is_sent_as_the_platform_marking(client, statement, kind, text, order):
    c, calls = client

    result = _push(c, _marking(definition_type="statement", definition={"statement": statement}))

    assert result["refused"] == []
    inp = calls[0][1]["input"]
    assert (inp["definition_type"], inp["definition"], inp["x_opencti_order"]) == (kind, text, order)


# ── An object carrying a marking that was not imported is refused ────────────

@pytest.mark.parametrize("refs", [lambda i: [i], lambda i: i], ids=["list", "bare string"])
def test_an_object_carrying_a_marking_refused_by_us_is_not_sent(client, refs):
    c, calls = client
    bad = _marking(id="marking-definition--00000000-0000-4000-8000-00000000aaa1",
                   definition_type="tlp", definition={"tlp": "purple"})
    carrying = _identity("Carrying", object_marking_refs=refs(bad["id"]))
    clean = _identity("Clean")

    result = _push(c, carrying, bad, clean)

    assert [r["id"] for r in result["refused"]] == [bad["id"], carrying["id"]]
    assert result["refused"][1]["error"] == "one of its markings was not imported"
    assert result["imported"] == [clean["id"]]
    assert [v["input"]["stix_id"] for _q, v in calls] == [clean["id"]]


def test_an_object_carrying_a_marking_refused_by_the_destination_is_not_sent(client, monkeypatch):
    c, calls = client
    marking = _marking(id="marking-definition--00000000-0000-4000-8000-00000000aaa2",
                       definition_type="statement", definition={"statement": "Internal use only"})
    carrying = _identity("Refused marking carrier", object_marking_refs=[marking["id"]])
    clean = _identity("Clean again")

    def refusing(query, variables, **kwargs):
        if query.startswith("query"):
            return {"data": {"markingDefinition": None}}
        calls.append((query, variables))
        if "markingDefinitionAdd" in query:
            return {"data": {"markingDefinitionAdd": None}}
        return {"data": {"identityAdd": {"id": "ok-1"}}}

    monkeypatch.setattr(c, "graphql", refusing)
    result = _push(c, marking, carrying, clean)

    assert [r["id"] for r in result["refused"]] == [marking["id"], carrying["id"]]
    assert result["imported"] == [clean["id"]]
    assert [v["input"]["stix_id"] for _q, v in calls] == [marking["id"], clean["id"]]


def test_a_label_before_its_refused_marking_is_not_sent(client):
    c, calls = client
    bad = _marking(definition_type="tlp", definition={"tlp": "purple"})
    label = {"type": "label", "id": "label--00000000-0000-4000-8000-000000001873", "value": "x",
             "object_marking_refs": [bad["id"]]}

    result = _push(c, label, bad)

    assert calls == [] and [r["id"] for r in result["refused"]] == [bad["id"], label["id"]]


@pytest.mark.parametrize("lookup, sent", [
    ({"data": {"markingDefinition": {"id": "internal-1"}}}, True),
    ({"data": {"markingDefinition": None}}, False),
    ({"errors": [{"message": "forbidden"}], "data": {"markingDefinition": {"id": "internal-1"}}}, False),
    (["not an object"], False),
])
def test_an_object_is_sent_when_the_destination_already_holds_its_refused_marking(client, monkeypatch, lookup, sent):
    """A token without the right to write markings: the add is refused, the marking is there."""
    c, _calls = client
    marking = _marking(definition_type="statement", definition={"statement": "Internal use only"})
    carrying = _identity("Held marking carrier", object_marking_refs=[marking["id"]])

    def graphql(query, variables, **kwargs):
        if query.startswith("query"):
            assert variables == {"id": marking["id"]}
            return lookup
        if "markingDefinitionAdd" in query:
            return {"errors": [{"message": "You are not allowed to do this."}]}
        return {"data": {"identityAdd": {"id": "ok-1"}}}

    monkeypatch.setattr(c, "graphql", graphql)
    result = _push(c, marking, carrying)

    assert marking["id"] in [r["id"] for r in result["refused"]]
    assert (carrying["id"] in result["imported"]) is sent


@pytest.mark.parametrize("refs", ["marking-definition--x", [1, None, {"x": 1}], {"a": 1}])
def test_malformed_object_marking_refs_do_not_raise(client, refs):
    c, calls = client
    identity = _identity("Malformed refs", object_marking_refs=refs)

    result = _push(c, identity)

    assert result["refused"] == []
    assert result["imported"] == [identity["id"]]
    assert len(calls) == 1
