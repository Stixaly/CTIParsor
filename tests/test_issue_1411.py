"""#1411 — the names of a report share one MentionIndex, and are located the same."""
from __future__ import annotations

import gc
import json
import weakref

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import object_mentions, stage4_stix_mapping
from pipeline.object_mentions import MENTION_CAP, MentionIndex, entity_mentions
from pipeline.orchestrator import Document, RunOptions, run_document

TEXT = (
    "Été 𝒜 — İstanbul. The loader calls evil[.]example.com first.\n\n"
    "Orion was seen in May. Another team saw Orion Stealer in June.\n\n"
    "ORION came back after hxxps://c2[.]example.com/a and Orionis is a star.\n\n"
    + "Flood. " * (MENTION_CAP + 20)
)

CASES = [
    {"value": "Orion"},                                                     # repeated, any case
    {"value": "Orion Stealer"},                                             # overlaps the one above
    {"value": "İstanbul"},                                                  # lower() makes it longer
    {"value": "evil.example.com", "entity_type": "domain"},                 # defanged in the text
    {"value": "https://c2.example.com/a", "entity_type": "url"},
    {"value": "Flood"},                                                     # more than the cap
    {"value": "Nowhere"},
    {"value": "Nowhere", "quote": "Another team saw Orion Stealer"},        # the quote stands for it
    {"value": "Nowhere", "quote": "a sentence the report does not hold"},
    {"value": "Orion Stealer v2", "written": "Orion Stealer"},
]


@pytest.fixture()
def built(monkeypatch) -> list[str]:
    """The texts an index was built for."""
    texts: list[str] = []
    real = object_mentions._lower_with_map
    monkeypatch.setattr(object_mentions, "_lower_with_map", lambda text: texts.append(text) or real(text))
    return texts


def test_a_shared_index_gives_the_same_mentions(built):
    alone = [entity_mentions(TEXT, **case) for case in CASES]
    assert len(built) == len(CASES)
    built.clear()
    index = MentionIndex(TEXT)
    assert [entity_mentions(TEXT, **case, index=index) for case in CASES] == alone
    assert len(built) == 1
    assert [len(m) for m in alone] == [3, 1, 1, 1, 1, MENTION_CAP, 0, 1, 0, 1]
    for mention in alone[0]:
        assert TEXT[mention.start:mention.end].lower() == "orion"


def test_the_index_of_another_text_is_not_used():
    other = MentionIndex("Orion opens this other text.")
    [mention] = entity_mentions("Here Orion is not first.", "Orion", index=other)
    assert (mention.start, mention.sentence) == (5, "Here Orion is not first.")


def test_an_index_that_locates_nothing_costs_nothing(built):
    index = MentionIndex(TEXT)
    assert entity_mentions(TEXT, "", index=index) == []
    assert built == []


def _run(monkeypatch, text: str, names: list[str]):
    answer = json.dumps({"malware_families": names, "threat_actors": [], "tools": [],
                         "relationships": [], "ttps": []})
    monkeypatch.setattr("pipeline.stage3_llm._provider_ready", lambda provider=None: True)
    monkeypatch.setattr("pipeline.stage3_llm._call_llm", lambda *a, **k: answer)
    for module in ("stage2c_ttp_semantic", "stage2d_cyner", "stage2e_gliner"):
        monkeypatch.setattr(f"pipeline.{module}._SKIP_HEAVY", True)
    return run_document(
        Document(text=text, original_filename="r.txt", tlp_level="CLEAR"),
        RunOptions(consensus=False, document_relations=True, verify_relationships=False,
                   verify_ttps=False, llm_parallelism=1, disabled=frozenset({"2f"})))


def _malware_mentions(result) -> dict[str, list]:
    return {o.name: o.get("x_ctiparsor_mentions") for o in result.bundle.objects if o.type == "malware"}


def test_a_run_builds_as_many_indexes_for_twelve_names_as_for_two(monkeypatch, built):
    names = ["Brakavdok", "Felgurhix", "Jommipnor", "Pezquorys", "Takvulbra", "Lunfelkav",
             "Hixnordok", "Quotakmip", "Gurpezlun", "Vulryskav", "Noradokfel", "Mipbratak"]
    text = "Beacon to evil[.]example.com.\n\n" + "\n\n".join(
        f"First {n} ran. Then {n} was removed." for n in names)
    _run(monkeypatch, text, names[:2])
    few = len(built)
    built.clear()
    result = _run(monkeypatch, text, names)
    assert len(built) == few
    found = _malware_mentions(result)
    assert sorted(found) == sorted(names)
    for name, mentions in found.items():
        assert [result.text[m["start"]:m["end"]] for m in mentions] == [name, name]


def test_the_two_pass_mode_shares_the_index_of_its_chunk(monkeypatch, built):
    from pipeline import stage3_llm

    monkeypatch.setattr(stage3_llm, "classify_relationship_pairs", lambda *a, **k: [])
    result = stage3_llm.LLMEnrichmentResult(malware_families=["Brakavdok", "Felgurhix"],
                                            threat_actors=["Jommipnor"])
    known = [RawEntity(value="evil.example.com", entity_type=EntityType.DOMAIN)]
    text = "Jommipnor uses Brakavdok and Felgurhix with evil.example.com."
    stage3_llm._two_pass_chunk_relations(result, text, known, None, None, None, lambda *a: "")
    assert built == [text]


def test_an_index_is_dropped_after_its_pass(monkeypatch):
    indexes = weakref.WeakSet()
    real = MentionIndex.__init__

    def noted(self, text):
        real(self, text)
        indexes.add(self)

    monkeypatch.setattr(MentionIndex, "__init__", noted)
    alive: list[int] = []
    find = stage4_stix_mapping.find_mentions

    def after_the_names(*args, **kwargs):           # Stage 4, once every name is located
        gc.collect()
        alive.append(len(indexes))
        return find(*args, **kwargs)

    monkeypatch.setattr(stage4_stix_mapping, "find_mentions", after_the_names)
    _run(monkeypatch, "Brakavdok calls evil[.]example.com.", ["Brakavdok"])
    gc.collect()
    assert set(alive) == {0}
    assert list(indexes) == []
