"""Issue #1244 — Stage 3d verdicts: a duplicated claim number must not let the
last verdict win silently, and a modality word must be matched as a whole word
in the quote ("may" must not match "mayhem").

Two bugs, both in how the verifier's JSON answer is read:

1. `parse_numbered_claims` (pipeline/llm_parse.py) did `result[int(n)] = item`:
   two items with the same `n` and the LAST one overwrote the first without
   any detection — a contradictory "correction" appended at the end of the
   answer verified a claim the model had first refuted.  Fix: the FIRST
   verdict is kept, the duplicate is reported (out-set `conflicts`), and Stage
   3d holds the claim for review (ADR-0082) — never decided by the second.

2. stage3d_verify.py tested `word not in quote.lower()`: a substring test, so
   "may" matched "mayhem", "might" matched "mighty", and a one-letter word
   matched almost any sentence.  Fix: whole-word match (regex \\b) and a
   modality word shorter than two letters is refused outright.
"""
import json

import pytest

import pipeline.stage3d_verify as v
from pipeline import llm_stats
from pipeline.llm_parse import parse_numbered_claims
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

TEXT = "Actor0 uses Malware0 in the wild."
QUOTE = "Actor0 uses Malware0 in the wild."


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)


def _rels(n: int = 1) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value=f"Actor{i}", relationship_type="uses",
                              target_value=f"Malware{i}")
        for i in range(n)
    ])


def _reasons(out) -> dict[str, str]:
    return {h.source_value: h.reason for h in out.rel_review}


# ── parse_numbered_claims: a duplicated n keeps the FIRST verdict ──────────────

def test_a_duplicated_n_keeps_the_first_verdict():
    raw = json.dumps([
        {"n": 1, "verified": False, "quote": None},
        {"n": 1, "verified": True, "quote": QUOTE},
    ])
    result = parse_numbered_claims(raw, 2)
    assert result is not None
    # On the base the second item overwrote the first: verified is True here.
    assert result[1]["verified"] is False


def test_a_duplicated_n_is_reported_as_a_conflict():
    raw = json.dumps([
        {"n": 1, "verified": False, "quote": None},
        {"n": 1, "verified": True, "quote": QUOTE},
    ])
    conflicts: set[int] = set()
    result = parse_numbered_claims(raw, 2, conflicts=conflicts)
    assert result is not None
    assert result[1]["verified"] is False
    assert conflicts == {1}


def test_distinct_ns_are_all_kept_without_conflict():
    raw = json.dumps([{"n": 1, "verified": True}, {"n": 2, "verified": False}])
    conflicts: set[int] = set()
    result = parse_numbered_claims(raw, 2, conflicts=conflicts)
    assert result == {1: {"n": 1, "verified": True}, 2: {"n": 2, "verified": False}}
    assert conflicts == set()


# ── Stage 3d: contradictory verdicts for one claim → review, never the 2nd ──

def test_contradictory_duplicate_verdicts_hold_the_claim():
    before = llm_stats.snapshot().get("rel_verification_duplicate_n", 0)
    answer = json.dumps([
        {"n": 1, "verified": False, "quote": None},
        {"n": 1, "verified": True, "quote": QUOTE},
    ])
    out = v.verify_relationships(TEXT, _rels(1), lambda s, u: answer, enabled=True)
    # Never verified by the second verdict: the claim goes to review.
    assert out.relationships == []
    assert _reasons(out) == {"Actor0": "verification gave no true/false verdict"}
    assert llm_stats.snapshot().get("rel_verification_duplicate_n", 0) == before + 1


def test_duplicate_verdicts_hold_even_when_the_first_one_would_verify():
    answer = json.dumps([
        {"n": 1, "verified": True, "quote": QUOTE},
        {"n": 1, "verified": False, "quote": None},
    ])
    out = v.verify_relationships(TEXT, _rels(1), lambda s, u: answer, enabled=True)
    assert out.relationships == []
    assert len(out.rel_review) == 1


def test_a_single_verdict_per_claim_is_unaffected():
    text = TEXT + " Actor1 uses Malware1 in the wild."
    answer = json.dumps([
        {"n": 1, "verified": True, "quote": QUOTE},
        {"n": 2, "verified": True, "quote": "Actor1 uses Malware1 in the wild."},
    ])
    out = v.verify_relationships(text, _rels(2), lambda s, u: answer, enabled=True)
    assert [r.source_value for r in out.relationships] == ["Actor0", "Actor1"]
    assert out.rel_review == []


# ── The modality word must be a WHOLE word in the quote ──────────────────────

def _modal_fn(word: str, quote: str):
    """An llm_fn answering claim 1 verified with `quote` and the given
    hypothetical modality word."""
    answer = json.dumps([{"n": 1, "verified": True, "quote": quote,
                          "assertion": {"polarity": "affirmed", "modality": "hypothetical",
                                        "modality_word": word, "epoch": "current",
                                        "source": "report"}}])
    return lambda s, u, a=answer: a


def test_may_does_not_match_mayhem():
    quote = "The mayhem toolkit was observed in the wild."
    out = v.verify_relationships(quote, _rels(1),
                                 _modal_fn("may", quote), enabled=True)
    assert out.relationships == []
    assert _reasons(out) == {"Actor0": "modality word missing from the quote"}


def test_might_does_not_match_mighty():
    quote = "The mighty toolkit was observed in the wild."
    out = v.verify_relationships(quote, _rels(1),
                                 _modal_fn("might", quote), enabled=True)
    assert out.relationships == []
    assert _reasons(out) == {"Actor0": "modality word missing from the quote"}


def test_a_modality_word_present_as_a_whole_word_is_accepted():
    quote = "Actor0 may use Malware0 in the wild."
    out = v.verify_relationships(quote, _rels(1),
                                 _modal_fn("may", quote), enabled=True)
    assert len(out.relationships) == 1
    assert out.relationships[0].assertion.modality_word == "may"


def test_a_modality_word_before_punctuation_is_still_a_whole_word():
    quote = "Actor0 may, however, use Malware0."
    out = v.verify_relationships(quote, _rels(1),
                                 _modal_fn("may", quote), enabled=True)
    assert len(out.relationships) == 1


def test_a_single_letter_modality_word_is_refused():
    quote = "Actor0 a use Malware0 in the wild."      # 'a' IS a word of the quote
    out = v.verify_relationships(quote, _rels(1),
                                 _modal_fn("a", quote), enabled=True)
    assert out.relationships == []
    assert _reasons(out) == {"Actor0": "modality word missing from the quote"}
