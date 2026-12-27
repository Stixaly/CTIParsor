"""#966, second part: every occurrence of a model's entity, and a setting for the positions in the bundle."""
from __future__ import annotations

import json

import pytest

from models.schemas import EntityType, Mention, RawEntity
from pipeline.object_mentions import MENTION_CAP, absent_from_quote, locate_mentions

TEXT = "Play encrypts files. The Play group is back. Operators play a role. PLAY was seen again."


def _entity(value, start, source="cyner", etype=EntityType.MALWARE, end=None):
    mention = Mention(start=start, end=end or start + len(value), sentence="kept") if start is not None \
        else Mention(sentence="somewhere", mapped=False)
    return RawEntity(value=value, entity_type=etype, source=source, mentions=[mention])


def _written(text, entity):
    return [text[m.start:m.end] for m in entity.mentions]


@pytest.mark.parametrize("source", ["cyner", "gliner"])
def test_the_occurrences_a_model_missed_are_recorded_once(source):
    entity = _entity("Play", 25, source)
    assert locate_mentions(TEXT, [entity]) == {}
    # in the order of the text, each once, and not the verb
    assert _written(TEXT, entity) == ["Play", "Play", "PLAY"]
    assert [m.start for m in entity.mentions] == [0, 25, 68]
    assert entity.mentions[1].sentence == "The Play group is back."
    locate_mentions(TEXT, [entity])                 # a second pass adds nothing
    assert len(entity.mentions) == 3


def test_a_country_code_is_not_the_pronoun():
    text = "The US is hit. Us and them. It hit us in the US."
    entity = _entity("US", 4, "gliner", EntityType.LOCATION)
    locate_mentions(text, [entity])
    assert _written(text, entity) == ["US", "US"]


def test_a_name_the_model_tagged_in_lower_case_is_found_in_lower_case():
    text = "They run mimikatz. Then mimikatz again, and Mimikatz."
    entity = _entity("mimikatz", 9)
    locate_mentions(text, [entity])
    assert len(entity.mentions) == 3


def test_an_occurrence_only_the_model_can_see_stays():
    text = "The Fancy\nBear group. Fancy Bear again."
    entity = _entity("Fancy Bear", 4)
    locate_mentions(text, [entity])
    assert [(m.start, m.end) for m in entity.mentions] == [(4, 14), (22, 32)]


def test_a_mention_without_a_place_goes_when_the_name_is_found():
    found, lost = _entity("Play", None), _entity("Conti", None)
    locate_mentions(TEXT, [found, lost])
    assert all(m.mapped for m in found.mentions) and len(found.mentions) == 3
    assert lost.mentions == [Mention(sentence="somewhere", mapped=False)]


def test_the_gazetteer_keeps_the_occurrences_it_chose():
    entity = _entity("Play", 25, "gazetteer")
    locate_mentions(TEXT, [entity])
    assert [m.start for m in entity.mentions] == [25]


def test_the_cap_is_reported_for_a_model_too():
    text = " ".join(["Play is here."] * (MENTION_CAP + 7))
    entity = _entity("Play", 0)
    assert locate_mentions(text, [entity]) == {"malware:play": 7}
    assert len(entity.mentions) == MENTION_CAP


@pytest.mark.parametrize("setting, exported", [(None, True), ("true", True), ("false", False)])
def test_the_bundle_carries_the_positions_unless_told_not_to(monkeypatch, setting, exported):
    from pipeline.stage3_llm import LLMEnrichmentResult
    from pipeline.stage4_stix_mapping import build_stix_bundle

    monkeypatch.delenv("STIX_MENTIONS", raising=False)
    if setting is not None:
        monkeypatch.setenv("STIX_MENTIONS", setting)
    entity, twin = _entity("Play", 25), _entity("Play", 25, "gliner", EntityType.TOOL)
    locate_mentions(TEXT, [entity, twin])
    result = build_stix_bundle([entity, twin], LLMEnrichmentResult(malware_families=["Play"]), "a.txt",
                               report_text=TEXT)
    objects = json.loads(result.serialize())["objects"]
    malware = next(o for o in objects if o["type"] == "malware")
    assert ("x_ctiparsor_mentions" in malware) is exported
    assert [m["start"] for m in malware.get("x_ctiparsor_mentions", [])] == ([0, 25, 68] if exported else [])
    assert len(entity.mentions) == 3                # the application keeps them either way


def test_the_run_records_the_setting(monkeypatch):
    from api.run_config import _CAPTURED_ENV

    assert "STIX_MENTIONS" in _CAPTURED_ENV


@pytest.mark.parametrize("name, quote", [
    ("APT28", "The group known as APT 28 sent the emails."),        # written with a space
    ("Cobalt Strike", "They used\ncobalt-strike beacons."),
    ("Play", "Two Playcrypt samples were found."),                  # inside a longer word: not reported
    ("GhostMal", ""), ("GhostMal", None), ("…", "Some sentence."),
])
def test_a_sentence_that_holds_the_name_is_not_reported(name, quote):
    assert absent_from_quote(name, quote) is None


def test_a_sentence_without_the_name_is_reported_and_cut():
    said = absent_from_quote("GhostMal", "The backdoor  reads\nthe registry.")
    assert said is not None and "“The backdoor reads the registry.”" in said
    long = absent_from_quote("GhostMal", "word " * 200)
    assert long is not None and long.endswith("…”") and len(long) < 400


def test_the_card_says_that_the_quoted_sentence_does_not_name_it(temp_db):
    from api.db import get_conn
    from api.worker import _save_entities
    from pipeline.stage3_llm import LLMEnrichmentResult, NamedEntityQuote

    report = "The backdoor reads the registry. APT29 sent it."
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["GhostMal"], entity_quotes=[
        NamedEntityQuote(name="APT29", evidence_text="APT29 sent it."),
        NamedEntityQuote(name="GhostMal", evidence_text="The backdoor reads the registry.")])
    with get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                     "VALUES ('j966q','r.txt','processing','t','t')")
    _save_entities("j966q", [], llm, report_text=report)
    with get_conn() as conn:
        rows = {r["value"]: r for r in conn.execute(
            "SELECT value, context, held_reason FROM entities WHERE job_id='j966q'").fetchall()}
    assert rows["APT29"]["context"] == ""
    assert "does not contain it" in rows["GhostMal"]["context"]
    assert rows["GhostMal"]["held_reason"] is None      # said on the card, not held back
