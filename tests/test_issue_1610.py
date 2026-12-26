"""Issue #1610 — a campaign kept by the keyword fallback leaves a trace.

The fallback accepts a campaign name when one word of 5+ letters (not a generic
noun) appears anywhere in the chunk or the document context, so an invented
"Ukraine ... Campaign" passes when the report only mentions Ukraine. The
acceptance stays as it is; the counter makes it visible in the run's stats.
"""

import pytest

from pipeline import llm_stats
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage3b_validate import validate_llm_result


@pytest.fixture(autouse=True)
def _fresh_stats(monkeypatch):
    monkeypatch.setattr(llm_stats, "_stats", {"last_error": ""})


def test_keyword_fallback_acceptance_is_counted():
    result = LLMEnrichmentResult(campaign_name="Ukraine Espionage Campaign")
    out = validate_llm_result(result, "Ukraine was the target of a phishing wave.")
    assert out.campaign_name == "Ukraine Espionage Campaign"
    assert llm_stats.snapshot()["campaign_keyword_fallback"] == 1


def test_exact_campaign_name_is_not_counted_as_fallback():
    result = LLMEnrichmentResult(campaign_name="Operation Tiger")
    out = validate_llm_result(result, "Operation Tiger began in May.")
    assert out.campaign_name == "Operation Tiger"
    assert "campaign_keyword_fallback" not in llm_stats.snapshot()
