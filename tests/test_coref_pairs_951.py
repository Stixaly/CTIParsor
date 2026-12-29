"""The minimal pairs of the references, and the value of a right one for Stage 3d (#951)."""
import json

import pytest

from evaluation import coref_pairs_951 as c
from models.schemas import EntityType, RawEntity

GOLD = {
    "doc_id": "d1", "layers": ["entities", "relations"],
    "entities": [{"type": "threat_actor", "value": "Alder Wolf", "aliases": []},
                 {"type": "threat_actor", "value": "Birch Fox", "aliases": []},
                 {"type": "malware", "value": "Oldrat", "aliases": []}],
    "relations": [
        {"source": "Alder Wolf", "type": "uses", "target": "Oldrat", "quote": "The group used Oldrat.",
         "anaphora": {"end": "source", "words": "the group"}},
        {"source": "Alder Wolf", "type": "drops", "target": "Oldrat", "quote": "The group used Oldrat.",
         "anaphora": {"end": "target", "words": "Oldrat"}},                       # no second malware for a twin
        {"source": "Alder Wolf", "type": "targets", "target": "a bank", "quote": "Alder Wolf hit a bank.",
         "anaphora": False},
        {"source": "Alder Wolf", "type": "targets", "target": "Oldrat", "quote": "Not in the text.",
         "anaphora": {"end": "source", "words": "Not"}},
        {"source": "Alder Wolf", "type": "exploits", "target": "Oldrat", "quote": "The group used Oldrat.",
         "anaphora": {"end": "source", "words": "both campaigns"}}]}
TEXT = "Birch Fox is older. Alder Wolf hit a bank.\nThe group used Oldrat."


def _chain(entity: str, start: int, end: int) -> str:
    mention = {"surface": "The group", "start": start, "end": end}
    return json.dumps({"chains": [{"entity": entity, "mentions": [mention]}]})


def test_the_pairs_come_by_two_in_both_languages():
    seen = [(k.pair, k.lang) for k in c.CASES]
    assert all(seen.count(s) == 2 for s in seen) and {lang for _, lang in seen} == {"en", "fr"}
    for case in c.CASES:
        text, start, end = c.plain(case)
        assert "[[" not in text and text[start:end] in case.text
        assert case.answer == c.OPEN or any(case.answer == v for v, _ in case.names)
        assert all(v in text for v, _ in case.names if v == case.answer)


def test_the_rules_never_name_the_wrong_group_and_read_french_as_english():
    totals = c.run_pairs("local")["totals"]
    assert totals["en"] == totals["fr"] == {"right": 7, "not seen": 2, "held open": 1}


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_what_the_model_leaves_out_between_two_groups_is_kept_open(lang):
    case = next(k for k in c.CASES if k.pair == "second group" and k.lang == lang and k.answer == c.OPEN)
    assert c.outcome(case, "llm", lambda s, u: json.dumps({"chains": []})) == "right"
    text, start, end = c.plain(case)
    chain = {"entity": "Birch Fox", "mentions": [{"surface": text[start:end], "start": start, "end": end}]}
    assert c.outcome(case, "llm", lambda s, u: json.dumps({"chains": [chain]})) == "guessed"  # one note, not two


@pytest.mark.parametrize("words", ["il est possible", "il s'agit", "il y a", "il n'y a", "il ne faut", "il se peut",
                                   "il est à noter", "il est peu probable", "il n'est pas possible",
                                   "il a été signalé que", "IL", "file", "le groupement", "bank.co.il",
                                   "les opérateurs"])
def test_a_french_word_that_stands_for_nothing_is_no_reference(words):
    from pipeline.coref import resolve_local
    entity = RawEntity(value="Alder Wolf", entity_type=EntityType.THREAT_ACTOR)
    found = resolve_local(f"Alder Wolf a visé une banque et {words} ...", [entity])
    assert not found.notes and not found.ambiguous


@pytest.mark.parametrize("words", ["Le groupe Birch Fox", "The group Birch Fox", "Le groupe « Birch Fox »",
                                   "Le groupe\nBirch Fox", "The group\nBirch Fox", "The group ‘Birch Fox’",
                                   "The group\u202fBirch Fox", "The group menuPass", "The group Cedar Lynx"])
def test_a_noun_followed_by_its_name_refers_to_nothing_before(words):
    from pipeline.coref import resolve_local
    names = ("Alder Wolf", "Birch Fox", "menuPass")
    entities = [RawEntity(value=v, entity_type=EntityType.THREAT_ACTOR) for v in names]
    found = resolve_local(f"Alder Wolf hit a bank. {words} hit a port.", entities)
    assert not found.notes and not found.ambiguous


@pytest.mark.parametrize("words", ["The group PowerShell script ran", "The Group Returns", "THE GROUP USED IT",
                                   "The group\nUsed a port", "Il est à l'origine de l'attaque",
                                   "It is a loader that runs", "It is believed to be old"])
def test_a_true_reference_is_not_taken_for_a_name_or_an_empty_word(words):
    from pipeline.coref import resolve_local
    entities = [RawEntity(value="Alder Wolf", entity_type=EntityType.THREAT_ACTOR),
                RawEntity(value="PowerShell", entity_type=EntityType.TOOL)]
    found = resolve_local(f"Alder Wolf hit a bank. {words}.", entities)
    assert found.notes and found.notes[0].resolves_to == "Alder Wolf"


@pytest.mark.parametrize("sentence, held", [
    ("The group hit banks in Ruritania.", True), ("It hit banks in Ruritania.", True),
    ("It is reported that banks in Ruritania were hit.", False),
    ("Police said that banks in Ruritania were hit.", False),
    ("Il a été signalé que des banques de Ruritania ont été visées.", False)])
def test_an_empty_word_holds_no_relationship_read_with_the_local_rules(sentence, held):
    from models.schemas import EvidenceLabel
    from pipeline.coref import resolve_local
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, _attach_coref
    text = f"Alder Wolf and Birch Fox are active. {sentence}"
    entities = [RawEntity(value=v, entity_type=EntityType.THREAT_ACTOR) for v in ("Alder Wolf", "Birch Fox")]
    rel = RelationshipExtracted(source_value="Alder Wolf", relationship_type="targets", target_value="Ruritania",
                                confidence=0.8, evidence_label=EvidenceLabel.OBSERVED, evidence_text=sentence)
    out = _attach_coref(LLMEnrichmentResult(relationships=[rel]), resolve_local(text, entities), text)
    assert (len(out.relationships), len(out.rel_review)) == ((0, 1) if held else (1, 0))


@pytest.mark.parametrize("sentence, held", [("The group hit banks in Ruritania.", True),
                                            ("It is reported that banks in Ruritania were hit.", False)])
def test_only_a_reference_with_a_type_holds_a_relationship_that_the_model_left_open(sentence, held):
    from models.schemas import EvidenceLabel
    from pipeline.coref import resolve_llm
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, _attach_coref
    text = f"Alder Wolf and Birch Fox are active. {sentence}"
    entities = [RawEntity(value=v, entity_type=EntityType.THREAT_ACTOR) for v in ("Alder Wolf", "Birch Fox")]
    found = resolve_llm(text, entities, lambda s, u: json.dumps({"chains": []}))
    rel = RelationshipExtracted(source_value="Alder Wolf", relationship_type="targets", target_value="Ruritania",
                                confidence=0.8, evidence_label=EvidenceLabel.OBSERVED, evidence_text=sentence)
    out = _attach_coref(LLMEnrichmentResult(relationships=[rel]), found, text)
    assert (len(out.relationships), len(out.rel_review)) == ((0, 1) if held else (1, 0))


@pytest.mark.parametrize("named, expected", [("Alder Wolf", "right"), ("Birch Fox", "wrong name")])
def test_a_model_answer_is_scored_on_the_name(named, expected):
    case = next(k for k in c.CASES if k.pair == "cited third party" and k.lang == "en" and k.answer == "Alder Wolf")
    case = c.Case(case.pair, "en", case.text, case.answer, c._TWO)
    _, start, end = c.plain(case)
    answer = _chain(named, start, end)
    assert c.outcome(case, "llm", lambda s, u: answer) == expected


def test_guessing_between_two_groups_is_not_right():
    case = next(k for k in c.CASES if k.pair == "second group" and k.lang == "en" and k.answer == c.OPEN)
    _, start, end = c.plain(case)
    answer = _chain("Birch Fox", start, end)
    assert c.outcome(case, "llm", lambda s, u: answer) == "guessed"


def test_only_a_reference_that_can_be_asked_is_asked():
    claims, left = c.claims_of(GOLD, TEXT)
    assert [k.triple(False) for k in claims] == [("Alder Wolf", "uses", "Oldrat")]
    assert claims[0].triple(True) == ("Birch Fox", "uses", "Oldrat")
    assert left == {"no other entity of that type": 1, "the sentence is not in the text": 1,
                    "the reference is outside the sentence": 1}


def test_the_annotated_name_reaches_the_prompt_only_in_its_arm(monkeypatch, tmp_path):
    prompts: list[str] = []

    def llm(system, user):
        if "coreference" in system:
            return json.dumps({"chains": []})
        prompts.append(user)
        return json.dumps([{"n": 1, "verified": "Birch Fox —" not in user, "quote": "The group used Oldrat."}])

    doc = c.inhouse.InhouseDoc("d1", tmp_path / "source.txt", GOLD, frozenset({"relations"}))
    monkeypatch.setattr(c.inhouse, "load", lambda root: [doc])
    report = c.run_bound(tmp_path, lambda d: TEXT, llm)
    assert report["claims"] == 1 and report["resolution"] == {"eligible": 1}
    helped = ['"the group" = "Alder Wolf"' in p for p in prompts]
    assert len(prompts) == 6 and helped == [False, False, False, False, True, False]
    assert sum(report["arms"]["annotated"]["right"].values()) == 1


def test_a_sentence_is_found_whatever_the_pdf_did_to_its_hyphens():
    text = "x. The\u2011group\u2019s tool, Old\u2011 rat, ran. y"
    span = c._locate(text, "The group's tool, Oldrat, ran.")
    assert span is not None and text[span[0]:span[1]] == "The\u2011group\u2019s tool, Old\u2011 rat, ran"
    assert c._locate(text, "Another") is None and c._locate(text, "") is None
