"""#1835: a use that ended is affirmed and past, not denied; the time words are read in French too."""
import json

import pytest

from models.schemas import coerce_assertion, epoch_backed_by
from pipeline import stage3d_verify as v
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

PAST = {"polarity": "affirmed", "modality": "certain", "epoch": "past", "source": "report"}


@pytest.mark.parametrize("sentence, epoch", [
    ("Autrefois, Loup Gris utilisait Vieuxrat.", "past"),
    ("Loup Gris avait précédemment utilisé Vieuxrat.", "past"),
    ("Loup Gris n'utilise plus Vieuxrat.", "past"),
    ("Loup Gris n\u2019emploie plus Vieuxrat.", "past"),
    ("Loup Gris ne déploie plus Vieuxrat.", "past"),
    ("Loup Gris a utilisé Vieuxrat jusqu'à la saisie de son serveur.", "past"),
    ("Lors d'une campagne antérieure, Loup Gris a utilisé Vieuxrat.", "past"),
    ("Loup Gris a utilisé Vieuxrat, puis l'a abandonné.", "past"),
    ("Alder Wolf has since replaced Oldrat.", "past"),
    ("Oldrat has since been replaced by Newrat.", "past"),
    ("Alder Wolf ceased using Oldrat.", "past"),
    ("Loup Gris ne s'appuie plus sur Vieuxrat.", "past"),
    ("Loup Gris n'en fait plus usage.", "past"),
    ("Loup Gris n'y recourt plus.", "past"),
    ("Loup Gris a cessé d'utiliser Vieuxrat.", "past"),
    ("Loup Gris a arrêté d'utiliser Vieuxrat.", "past"),
    ("Loup Gris a depuis remplacé Vieuxrat.", "past"),
    ("Loup Gris a utilisé Vieuxrat jusqu'en mars.", "past"),
    ("Loup Gris a utilisé Vieuxrat jusqu'à l'arrestation de ses membres.", "past"),
    ("Loup Gris utilise Vieuxrat jusqu'à présent.", "current"),
    ("Loup Gris utilise Vieuxrat jusqu'à maintenant.", "current"),
    ("Vieuxrat envoie des fichiers jusqu'à 2 Mo.", "current"),
    ("Un membre de Loup Gris, arrêté en mars, utilisait Vieuxrat.", "current"),
    ("Loup Gris a utilisé Vieuxrat.", "current"),
    ("Loup Gris utilise plus souvent Vieuxrat.", "current"),
    ("Loup Gris a utilisé Vieuxrat sur les postes.", "current"),
])
def test_the_time_words_are_read_in_french(sentence, epoch):
    assert epoch_backed_by(coerce_assertion(PAST), sentence).epoch.value == epoch


@pytest.mark.parametrize("prompt", [v._VERIFY_SYSTEM, v._VERIFY_SYSTEM_DOCUMENT])
def test_both_prompts_tell_an_ended_use_from_a_denial(prompt):
    words = " ".join(prompt.split())
    assert '"denied" is only for a text that says it was NEVER true' in words
    assert '"hypothetical": the text leaves it open' in words


def test_an_ended_use_ships_affirmed_and_past(monkeypatch):
    sentence = "Alder Wolf stopped using Oldrat after the takedown."
    answer = [{"n": 1, "verified": True, "quote": sentence, "context": "statement", "assertion": PAST}]
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    relation = RelationshipExtracted(source_value="Alder Wolf", relationship_type="uses", target_value="Oldrat")
    out = v.verify_relationships(sentence, LLMEnrichmentResult(relationships=[relation]),
                                 lambda s, u: json.dumps(answer), enabled=True)
    assert [(r.assertion.polarity.value, r.assertion.epoch.value) for r in out.relationships] == [("affirmed", "past")]
