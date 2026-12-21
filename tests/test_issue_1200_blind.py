"""Issue #1200, point 4 — STIX_VERIFY_BLIND vs ADR-0119: the incompatibility is declared.

The blind answer schema is `{q, target, quote}` (issue #962): it carries no
verdict polarity and no assertion, so a claim the blind question retrieves keeps
the extraction's status (`_claim_assertion` falls back to it).  A relation the
text denies — "APT29 did not use Nightbell" — retrieved by the blind question with
that very sentence as quote therefore ships AFFIRMED when the extraction
defaulted to affirmed.

Why the proportionate correction is to DOCUMENT the incompatibility rather than
to detect the negation on the returned citation: the blind schema is locked
(tests/test_issue_962.py pins `{q, target, quote}`), ADR-0138 measures every form
variant on the verifier bench before any prompt/schema change is adopted, the
module's design note forbids deciding negation from a regex on "not" in code,
and the mode is off by default.  So the form is declared incompatible with
ADR-0119's "denied is kept and marked" guarantee via `BLIND_FORM_RENDERS_ASSERTION`,
and the module docstring says so where STIX_VERIFY_BLIND is configured.
"""
import json

import pytest

import pipeline.stage3d_verify as v
from models.schemas import AssertionPolarity
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)
    monkeypatch.setattr(v, "_VERIFY_HOLD_NON_STATEMENT", False)


def _blind_run(text, rels, blind_answer):
    return v.verify_relationships(text, LLMEnrichmentResult(relationships=rels),
                                  lambda s, u: blind_answer, enabled=True, blind=True)


def test_the_blind_form_declares_it_does_not_render_assertion():
    # the ADR-0119 incompatibility is declared in code, not left implicit
    assert v.BLIND_FORM_RENDERS_ASSERTION is False
    assert "ADR-0119" in v.__doc__
    blind_cfg = v.__doc__.split("STIX_VERIFY_BLIND", 1)[1]
    assert "ADR-0119" in blind_cfg


def test_a_denied_relation_retrieved_blind_keeps_the_extraction_status():
    # The defect scenario, pinned as the documented behaviour: the blind answer
    # retrieves the pair with the DENYING sentence as quote, and the claim is
    # kept (never dropped — ADR-0119's other half) with the extraction's default
    # polarity, because the blind form renders no polarity of its own.
    text = "APT29 did not use Nightbell."
    rels = [RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                  target_value="Nightbell")]
    blind_answer = json.dumps([{"q": 1, "target": "Nightbell", "quote": text}])
    out = _blind_run(text, rels, blind_answer)
    assert len(out.relationships) == 1 and out.rel_review == []
    rel = out.relationships[0]
    assert rel.evidence_text == text                      # the denying sentence is the citation
    assert rel.assertion.polarity == AssertionPolarity.AFFIRMED   # ← the documented #1200 limitation
    assert v.BLIND_FORM_RENDERS_ASSERTION is False


def test_a_claim_the_blind_answer_does_not_retrieve_still_goes_to_review():
    # unchanged: only the retrieved pairs are kept
    text = "APT29 uses SUNBURST in the wild."
    rels = [RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                  target_value="Nightbell")]
    blind_answer = json.dumps([{"q": 1, "target": "SUNBURST",
                                 "quote": "APT29 uses SUNBURST in the wild."}])
    out = _blind_run(text, rels, blind_answer)
    assert out.relationships == []
    assert out.rel_review[0].reason == "verification answer silent on this claim"
