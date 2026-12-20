"""Issue #1243 — paragraph_first must not drop a claim whose triple matches a
kept claim's triple.

In paragraph_first mode (#962 variant 5, opt-in via STIX_VERIFY_PARAGRAPH_FIRST)
the verifier first checks the paragraph of each claim's extraction citation,
then widens to the whole text only the claims nothing was found for there.
That "rest" list used to be computed BY TRIPLE VALUE
(`{(r.source_value, r.relationship_type, r.target_value) for r in first.kept}`),
so a lot holding two claims with the same (source, type, target) triple lost
the second one silently when the first was kept on the paragraph: it matched
the kept set, never reached the widened pass, and ended in neither
`relationships`, nor `rel_review`, nor the refuted count — the run log no
longer totalled len(rels).

The fix identifies the kept claims by their INDEX in the lot (not by value) and
adds a per-lot control counter: kept + held + refuted == lot size.
"""
import json
import logging
import re

import pytest

import pipeline.stage3d_verify as v
from pipeline import llm_stats
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

_CLAIM = re.compile(r'^(\d+)\. "([^"]+)" (\S+) "([^"]+)"$', re.MULTILINE)
_SUMMARY = re.compile(
    r"Verification: (\d+)/(\d+) relationships verified, (\d+) refuted, (\d+) held")

# One paragraph holding both claims' citations, plus a filler paragraph so
# the citation passage is a strict restriction of the whole text.
_PARA1 = "APT29 deployed SUNBURST against SolarWinds."
_PARA2 = "A second paragraph the citations never mention."
_TEXT = _PARA1 + "\n\n" + _PARA2
_QUOTE = "APT29 deployed SUNBURST against SolarWinds."


def _lot() -> LLMEnrichmentResult:
    """Two claims with the SAME triple, both cited in the first paragraph.
    Distinct confidences so the test can tell which one survived."""
    return LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="APT29", relationship_type="uses",
                              target_value="SUNBURST", confidence=0.9,
                              evidence_text=_QUOTE),
        RelationshipExtracted(source_value="APT29", relationship_type="uses",
                              target_value="SUNBURST", confidence=0.8,
                              evidence_text=_QUOTE),
    ])


def _llm(paragraph_pass: dict[int, bool], whole_text_pass: dict[int, bool],
         whole_text_quote: str = _QUOTE):
    """An llm_fn answering the paragraph-only pass with `paragraph_pass` and any
    pass that sees the whole text with `whole_text_pass`, both as
    {claim number: verified}."""
    calls: list[str] = []

    def llm_fn(system: str, user: str) -> str:
        calls.append(user)
        widened = _PARA2 in user
        verdicts = whole_text_pass if widened else paragraph_pass
        quote = whole_text_quote if widened else _QUOTE
        return json.dumps([
            {"n": int(n), "verified": verdicts[int(n)],
             "quote": quote if verdicts[int(n)] else None}
            for n, *_ in _CLAIM.findall(user)
        ])
    return llm_fn, calls


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)


def _summary(caplog) -> tuple[int, int, int, int]:
    """(kept, total, refuted, held) from the final 'Verification:' log line."""
    for rec in caplog.records:
        m = _SUMMARY.search(rec.getMessage())
        if m:
            return tuple(int(g) for g in m.groups())
    raise AssertionError("no 'Verification:' summary logged")


def test_a_second_claim_with_the_same_triple_is_widened_not_lost(caplog):
    """Lot of two claims with the same triple.  On the paragraph pass the
    first is verified, the second refuted; the second must then be re-verified
    on the WHOLE text — here it verifies — and ship."""
    llm_fn, calls = _llm(paragraph_pass={1: True, 2: False}, whole_text_pass={1: True})
    lost_before = llm_stats.snapshot().get("rel_verification_lost", 0)
    with caplog.at_level(logging.INFO, logger="pipeline.stage3d_verify"):
        out = v.verify_relationships(_TEXT, _lot(), llm_fn,
                                     enabled=True, paragraph_first=True)
    # The widened pass ran (two LLM calls: paragraph, then whole text).
    assert len(calls) == 2 and _PARA2 in calls[1]
    # BOTH claims ship — the second one was widened, not dropped.
    assert sorted(r.confidence for r in out.relationships) == [0.8, 0.9]
    assert out.rel_review == []
    # Control counter: kept + held + refuted == lot size.
    kept, total, refuted, held = _summary(caplog)
    assert (kept, total, refuted, held) == (2, 2, 0, 0)
    assert kept + refuted + held == total == 2
    assert llm_stats.snapshot().get("rel_verification_lost", 0) == lost_before


def test_a_second_claim_with_the_same_triple_can_end_in_review(caplog):
    """Same lot, but the widened pass cannot decide the second claim (quote
    not in the whole text): it must land in rel_review, never vanish."""
    llm_fn, calls = _llm(paragraph_pass={1: True, 2: False}, whole_text_pass={1: True},
                         whole_text_quote="A sentence the report never says.")
    with caplog.at_level(logging.INFO, logger="pipeline.stage3d_verify"):
        out = v.verify_relationships(_TEXT, _lot(), llm_fn,
                                     enabled=True, paragraph_first=True)
    assert len(calls) == 2
    assert [r.confidence for r in out.relationships] == [0.9]      # first kept
    assert [h.confidence for h in out.rel_review] == [0.8]         # second held
    assert out.rel_review[0].reason == "quote not found in the text"
    kept, total, refuted, held = _summary(caplog)
    assert (kept, total, refuted, held) == (1, 2, 0, 1)
    assert kept + refuted + held == total == 2


def test_a_second_claim_with_the_same_triple_can_be_refuted_on_widening(caplog):
    """Same lot, but the whole-text pass refutes the second claim: it must
    count in `removed`, so the summary still totals the lot size."""
    llm_fn, calls = _llm(paragraph_pass={1: True, 2: False}, whole_text_pass={1: False})
    with caplog.at_level(logging.INFO, logger="pipeline.stage3d_verify"):
        out = v.verify_relationships(_TEXT, _lot(), llm_fn,
                                     enabled=True, paragraph_first=True)
    assert len(calls) == 2
    assert [r.confidence for r in out.relationships] == [0.9]
    assert out.rel_review == []
    kept, total, refuted, held = _summary(caplog)
    assert (kept, total, refuted, held) == (1, 2, 1, 0)
    assert kept + refuted + held == total == 2


def test_both_claims_kept_on_the_paragraph_never_reaches_the_widened_pass():
    """Edge case: when every claim of the lot verifies on the paragraph, no
    widened call happens and the lot is fully accounted for."""
    llm_fn, calls = _llm(paragraph_pass={1: True, 2: True}, whole_text_pass={})
    out = v.verify_relationships(_TEXT, _lot(), llm_fn,
                                 enabled=True, paragraph_first=True)
    assert len(calls) == 1
    assert sorted(r.confidence for r in out.relationships) == [0.8, 0.9]
    assert out.rel_review == []


def test_paragraph_first_off_keeps_value_semantics_untouched():
    """Without paragraph_first the single whole-text pass is unchanged: two
    same-triple claims are decided independently by the one call."""
    llm_fn, calls = _llm(paragraph_pass={}, whole_text_pass={1: True, 2: False})
    out = v.verify_relationships(_TEXT, _lot(), llm_fn,
                                 enabled=True, paragraph_first=False)
    assert len(calls) == 1
    assert [r.confidence for r in out.relationships] == [0.9]
    assert out.rel_review == []
