"""Issue #954 / ADR-0119 — the assertion status of a relationship.

Four dimensions, all stated in the report text: polarity (affirmed/denied),
modality (certain/probable/hypothetical + the founding word), epoch
(current/past), source (report/named_third_party + the named party).  A
denied relationship is KEPT and marked (polarity=denied) — never silently
removed like a refuted claim; an undecidable one goes to rel_review (ADR-0082).

The four phrase types of the issue are tested through Stage 3d's verifier with
a stubbed LLM call, the bundle through Stage 4, and the gold's `negatives` are
counted (36 cases) — counted, not scored: no numeric target is set here.
"""
import json
from pathlib import Path

import pytest

import pipeline.stage3d_verify as v
from models.schemas import (
    ASSERTION_TEXT_CAP,
    AssertionEpoch,
    AssertionModality,
    AssertionPolarity,
    AssertionSource,
    AssertionStatus,
    assertion_from_json,
    assertion_to_json,
    coerce_assertion,
)
from pipeline import llm_stats
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, _normalize_llm_json
from pipeline.stage4_stix_mapping import build_stix_bundle


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)


def _result(*rels: RelationshipExtracted) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(relationships=list(rels))


def _rel(src="APT29", type_="uses", tgt="Nightbell", **kw) -> RelationshipExtracted:
    return RelationshipExtracted(source_value=src, relationship_type=type_, target_value=tgt, **kw)


def _answer(quote: str, assertion: dict | None = None, verified: bool = True) -> str:
    item = {"n": 1, "verified": verified, "quote": quote if verified else None}
    if assertion is not None:
        item["assertion"] = assertion
    return json.dumps([item])


# ── The schema: closed whitelists, capped text, explicit default ─────────────

def test_a_relationship_without_assertion_gets_the_explicit_default():
    rel = _rel()
    assert rel.assertion == AssertionStatus()
    assert (rel.assertion.polarity, rel.assertion.modality, rel.assertion.epoch, rel.assertion.source) == (
        AssertionPolarity.AFFIRMED, AssertionModality.CERTAIN, AssertionEpoch.CURRENT, AssertionSource.REPORT)


def test_coerce_assertion_whitelists_and_caps():
    assert coerce_assertion(None) == AssertionStatus()
    assert coerce_assertion("denied").polarity == AssertionPolarity.DENIED
    assert coerce_assertion({"polarity": "pwned", "modality": "???"}) == AssertionStatus()
    a = coerce_assertion({"polarity": "DENIED", "modality": " Hypothetical ",
                          "modality_word": "x" * 5000, "source": "named_third_party",
                          "source_name": "Vendor Z"})
    assert a.polarity == AssertionPolarity.DENIED
    assert a.modality == AssertionModality.HYPOTHETICAL
    assert len(a.modality_word) == ASSERTION_TEXT_CAP == 200
    assert a.source == AssertionSource.NAMED_THIRD_PARTY and a.source_name == "Vendor Z"


def test_assertion_json_round_trip_and_default_on_garbage():
    a = AssertionStatus(polarity=AssertionPolarity.DENIED, modality=AssertionModality.PROBABLE,
                        modality_word="likely", source=AssertionSource.NAMED_THIRD_PARTY,
                        source_name="Vendor Z")
    assert assertion_from_json(assertion_to_json(a)) == a
    assert assertion_from_json(None) == AssertionStatus()
    assert assertion_from_json("not json") == AssertionStatus()
    assert assertion_from_json('{"polarity": "nope"}') == AssertionStatus()


def test_normalize_llm_json_coerces_the_assertion_field():
    out = _normalize_llm_json({"relationships": [
        {"source": "A", "type": "uses", "target": "B", "assertion": {"polarity": "denied", "modality": "bogus"}},
        {"source": "C", "type": "uses", "target": "D", "assertion": None},
    ]})
    rels = out["relationships"]
    assert rels[0]["assertion"]["polarity"] == "denied"
    assert rels[0]["assertion"]["modality"] == "certain"     # unknown value → default, not a drop
    assert "assertion" not in rels[1]                          # null is an absence → the schema default


# ── Stage 3d: the four phrase types of the issue → four statuses ──────────────

def test_no_evidence_phrase_is_kept_with_polarity_denied():
    text = "We found no evidence that APT29 used Nightbell."
    before = llm_stats.snapshot().get("rel_assertion_denied", 0)
    out = v.verify_relationships(
        text, _result(_rel()),
        lambda s, u: _answer(text, {"polarity": "denied", "modality": "certain",
                                    "epoch": "current", "source": "report"}),
        enabled=True)
    assert len(out.relationships) == 1 and out.rel_review == []
    rel = out.relationships[0]
    assert rel.assertion.polarity == AssertionPolarity.DENIED
    assert rel.evidence_text == text                       # the denying sentence is the evidence
    assert llm_stats.snapshot().get("rel_assertion_denied", 0) == before + 1


def test_may_phrase_gives_hypothetical_with_the_founding_word_in_evidence():
    text = "APT29 may be linked to Nightbell."
    out = v.verify_relationships(
        text, _result(_rel(type_="related-to")),
        lambda s, u: _answer(text, {"polarity": "affirmed", "modality": "hypothetical",
                                    "modality_word": "may", "epoch": "current", "source": "report"}),
        enabled=True)
    rel = out.relationships[0]
    assert rel.assertion.modality == AssertionModality.HYPOTHETICAL
    assert rel.assertion.modality_word == "may"
    assert "may" in rel.evidence_text.lower()             # the founding word is IN the quote


def test_in_2019_phrase_gives_past_epoch():
    text = "In 2019, APT29 used Nightbell."
    out = v.verify_relationships(
        text, _result(_rel()),
        lambda s, u: _answer(text, {"polarity": "affirmed", "modality": "certain",
                                    "epoch": "past", "source": "report"}),
        enabled=True)
    assert out.relationships[0].assertion.epoch == AssertionEpoch.PAST


def test_vendor_attribution_gives_named_third_party_source():
    text = "Vendor Z attributes Nightbell to APT29."
    out = v.verify_relationships(
        text, _result(_rel(src="Nightbell", type_="attributed-to", tgt="APT29")),
        lambda s, u: _answer(text, {"polarity": "affirmed", "modality": "certain", "epoch": "current",
                                    "source": "named_third_party", "source_name": "Vendor Z"}),
        enabled=True)
    a = out.relationships[0].assertion
    assert a.source == AssertionSource.NAMED_THIRD_PARTY
    assert a.source_name == "Vendor Z"


def test_the_four_phrases_give_four_distinct_statuses():
    cases = [
        ("We found no evidence that APT29 used Nightbell.", "uses", "APT29", "Nightbell",
         {"polarity": "denied", "modality": "certain", "epoch": "current", "source": "report"}),
        ("APT29 may be linked to Nightbell.", "related-to", "APT29", "Nightbell",
         {"polarity": "affirmed", "modality": "hypothetical", "modality_word": "may",
          "epoch": "current", "source": "report"}),
        ("In 2019, APT29 used Nightbell.", "uses", "APT29", "Nightbell",
         {"polarity": "affirmed", "modality": "certain", "epoch": "past", "source": "report"}),
        ("Vendor Z attributes Nightbell to APT29.", "attributed-to", "Nightbell", "APT29",
         {"polarity": "affirmed", "modality": "certain", "epoch": "current",
          "source": "named_third_party", "source_name": "Vendor Z"}),
    ]
    statuses = []
    for text, type_, src, tgt, assertion in cases:
        out = v.verify_relationships(
            text, _result(_rel(src=src, type_=type_, tgt=tgt)),
            lambda s, u, a=assertion, q=text: _answer(q, a), enabled=True)
        statuses.append(out.relationships[0].assertion)
    assert len({s.model_dump_json() for s in statuses}) == 4


# ── Failure modes ─────────────────────────────────────────────────────────────

def test_llm_answer_without_assertion_gets_the_default_and_is_signaled():
    text = "APT29 uses Nightbell."
    before = llm_stats.snapshot().get("rel_assertion_defaulted", 0)
    out = v.verify_relationships(text, _result(_rel()),
                                 lambda s, u: _answer(text),          # no "assertion" key
                                 enabled=True)
    assert out.relationships[0].assertion == AssertionStatus()
    assert llm_stats.snapshot().get("rel_assertion_defaulted", 0) == before + 1


def test_a_non_certain_modality_whose_word_is_not_in_the_quote_is_held():
    text = "APT29 uses Nightbell."
    out = v.verify_relationships(
        text, _result(_rel()),
        lambda s, u: _answer(text, {"polarity": "affirmed", "modality": "probable",
                                    "modality_word": "likely", "epoch": "current", "source": "report"}),
        enabled=True)
    assert out.relationships == []
    assert len(out.rel_review) == 1
    assert out.rel_review[0].reason == "modality word missing from the quote"


def test_a_refuted_claim_is_still_removed_a_denied_one_is_not():
    text = "APT29 targets France. Something else entirely."
    out = v.verify_relationships(
        text, _result(_rel(type_="targets", tgt="France"), _rel(src="APT29", type_="drops", tgt="X")),
        lambda s, u: json.dumps([
            {"n": 1, "verified": False, "quote": None},
            {"n": 2, "verified": True, "quote": "Something else entirely.",
             "assertion": {"polarity": "denied", "modality": "certain", "epoch": "current", "source": "report"}},
        ]),
        enabled=True)
    assert [r.relationship_type for r in out.relationships] == ["drops"]
    assert out.relationships[0].assertion.polarity == AssertionPolarity.DENIED


def test_an_empty_or_cut_answer_holds_every_claim_for_review():
    text = "APT29 uses Nightbell."
    for answer in ("", "[{\"n\": 1, \"verified\": true, \"quo"):   # "" and a cut array
        out = v.verify_relationships(text, _result(_rel()), lambda s, u, a=answer: a, enabled=True)
        assert out.relationships == []
        assert [h.reason for h in out.rel_review] in (
            ["verification call failed"], ["verification answer unparseable"],
            ["verification answer silent on this claim"])      # a cut answer parses but decides nothing
        assert out.rel_review[0].assertion == AssertionStatus()  # the held claim carries the default


def test_empty_input_gives_zero_relations_and_no_call():
    calls = []
    out = v.verify_relationships("", _result(), lambda s, u: calls.append(1) or "[]", enabled=True)
    assert out.relationships == [] and out.rel_review == [] and calls == []
    assert _normalize_llm_json({"relationships": []})["relationships"] == []


def test_hostile_text_is_bounded_whitelisted_and_never_executed():
    # The report text is untrusted: it reaches the prompt, the quote and the
    # status.  Nothing here is evaluated or shelled out — every stored value is
    # a whitelisted enum or a capped plain string, and the DB write is
    # parameterised (api/routes/relationships.py).
    text = "APT29 uses Nightbell. <script>alert(1)</script> '; DROP TABLE relationships;-- $(rm -rf /)"
    hostile = {"polarity": "affirmed <script>", "modality": "certain",
               "modality_word": "<script>" + "A" * 5000, "epoch": "current", "source": "report"}
    out = v.verify_relationships(
        text, _result(_rel()),
        lambda s, u: _answer(text, hostile),                    # the quote IS in the text → kept
        enabled=True)
    assert len(out.relationships) == 1
    rel = out.relationships[0]
    assert rel.assertion.polarity == AssertionPolarity.AFFIRMED       # the payload was whitelisted away
    assert rel.assertion.modality == AssertionModality.CERTAIN
    assert len(rel.assertion.modality_word) == ASSERTION_TEXT_CAP     # capped at 200, not 5000
    stored = json.loads(assertion_to_json(rel.assertion))             # what the DB column would hold
    assert stored["polarity"] == "affirmed" and len(stored["modality_word"]) == 200
    # A hostile quote that is NOT in the text is held, never kept:
    out2 = v.verify_relationships(
        text, _result(_rel()),
        lambda s, u: _answer("This sentence is nowhere in the report.", hostile),
        enabled=True)
    assert out2.relationships == [] and out2.rel_review[0].reason == "quote not found in the text"


# ── Stage 4: the bundle carries the status ────────────────────────────────────

def test_the_bundle_marks_a_denied_relationship():
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["Nightbell"],
        relationships=[RelationshipExtracted(
            source_value="APT29", relationship_type="uses", target_value="Nightbell",
            evidence_text="We found no evidence that APT29 used Nightbell.",
            assertion=AssertionStatus(polarity=AssertionPolarity.DENIED))],
    )
    bundle = build_stix_bundle([], llm, "assertion")
    sros = [o for o in bundle.objects if getattr(o, "type", "") == "relationship"]
    assert len(sros) == 1
    sro = sros[0]
    assert sro.x_assertion_polarity == "denied"
    assert sro.x_assertion_modality == "certain"
    assert sro.x_assertion_epoch == "current"
    assert sro.x_assertion_source == "report"
    assert sro.x_evidence_text == "We found no evidence that APT29 used Nightbell."


def test_the_bundle_carries_a_non_default_status_verbatim():
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["Nightbell"],
        relationships=[RelationshipExtracted(
            source_value="APT29", relationship_type="related-to", target_value="Nightbell",
            assertion=AssertionStatus(modality=AssertionModality.HYPOTHETICAL, modality_word="may",
                                      epoch=AssertionEpoch.PAST,
                                      source=AssertionSource.NAMED_THIRD_PARTY, source_name="Vendor Z"))],
    )
    bundle = build_stix_bundle([], llm, "assertion2")
    sro = next(o for o in bundle.objects if getattr(o, "type", "") == "relationship")
    assert sro.x_assertion_polarity == "affirmed"
    assert sro.x_assertion_modality == "hypothetical"
    assert sro.x_assertion_epoch == "past"
    assert sro.x_assertion_source == "named_third_party"


# ── The gold's negatives: counted, not scored ────────────────────────────────

def test_the_gold_negatives_are_counted():
    """The gold's `negatives` (the denied behaviours) must be re-read as denied
    claims kept and marked — the count is checked so the corpus read is the
    real one; no numeric behaviour target is set here."""
    root = Path(__file__).resolve().parent.parent / "data" / "eval" / "inhouse"
    golds = sorted(root.glob("*/gold.json")) if root.is_dir() else []
    if not golds:
        pytest.skip("data/eval/inhouse is not in this checkout")
    negatives = [n for f in golds for n in json.loads(f.read_text(encoding="utf-8")).get("negatives", [])]
    relation_negatives = [n for n in negatives if n.get("kind") == "relation"]
    assert len(negatives) == 36          # the gold as of issue #954 — a count, not a target
    assert len(relation_negatives) == 12
    # Every relation negative is a denied triple: with #954 it is data to keep
    # and mark, not a claim that must be absent.
    for n in relation_negatives:
        assert isinstance(n.get("triple"), list) and len(n["triple"]) == 3
