"""`past` needs a quote that places the claim in time: a verb in the past tense does not (#954)."""
import json

import pytest

from models.schemas import AssertionEpoch, coerce_assertion, epoch_backed_by
from pipeline import llm_stats
from pipeline import stage3d_verify as v
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, _normalize_llm_json

PAST = {"polarity": "denied", "modality": "probable", "modality_word": "likely", "epoch": "past", "source": "report"}


@pytest.mark.parametrize("sentence, epoch", [
    ("Alder Wolf used Oldrat.", "current"),
    ("Oldrat was deployed through CVE-2022-41040.", "current"),      # the year of an identifier is no date
    ("Oldrat was deployed through CVE-2020-2021.", "current"),
    ("Oldrat was deployed through CVE\u20112022\u201141040.", "current"),
    ("Oldrat was deployed through CVE-2022-41040 in 2022.", "past"),
    ("The server listened on port 20190.", "current"),
    ("", "current"),
    ("In 2019, Alder Wolf used Oldrat.", "past"),
    ("In mid-2019, Alder Wolf used Oldrat.", "past"),
    ("У 2019 році група використала Oldrat.", "past"),
    ("2019年にOldratが使用された。", "past"),
    ("Alder Wolf used Oldrat in the 2010s.", "past"),
    ("Previously, Alder Wolf used Oldrat.", "past"),
    ("Alder Wolf no longer uses Oldrat.", "past"),
])
def test_past_is_kept_only_with_a_time_in_the_sentence(sentence, epoch):
    stated = coerce_assertion(PAST)
    kept = epoch_backed_by(stated, sentence)
    assert kept.epoch.value == epoch
    assert kept.model_copy(update={"epoch": AssertionEpoch.PAST}) == stated     # nothing else moves


def test_a_current_claim_stays_current_whatever_the_sentence_says():
    stated = coerce_assertion({"epoch": "current"})
    assert epoch_backed_by(stated, "In 2019, Alder Wolf used Oldrat.") is stated


@pytest.mark.parametrize("quote, epoch, counted", [
    ("Alder Wolf used Oldrat.", "current", 1), ("In 2019, Alder Wolf used Oldrat.", "past", 0)])
def test_the_verification_applies_it_to_the_quote_and_counts_it(monkeypatch, quote, epoch, counted):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    rel = RelationshipExtracted(source_value="Alder Wolf", relationship_type="uses", target_value="Oldrat")
    answer = json.dumps([{"n": 1, "verified": True, "quote": quote, "assertion": {"epoch": "past"}}])
    before = llm_stats.snapshot().get("rel_assertion_past_unbacked", 0)
    out = v.verify_relationships(quote, LLMEnrichmentResult(relationships=[rel]), lambda s, u: answer, enabled=True)
    assert [r.assertion.epoch.value for r in out.relationships] == [epoch]
    assert not out.rel_review                                    # the link ships either way
    assert llm_stats.snapshot().get("rel_assertion_past_unbacked", 0) == before + counted


def test_the_extraction_applies_it_too_for_a_run_without_verification():
    rels = _normalize_llm_json({"relationships": [
        {"source": "A", "type": "uses", "target": "B", "assertion": {"epoch": "past"}, "evidence_text": text}
        for text in ("A used B.", "In 2019, A used B.", None)]})["relationships"]
    assert [r["assertion"]["epoch"] for r in rels] == ["current", "past", "current"]
