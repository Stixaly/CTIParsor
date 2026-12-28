"""What Stage 3 tells of its own checks: a broken second pass (#1648), a technique proposed
without a known id (#1241), a campaign kept on one word (#1610)."""
import json

import pytest

import pipeline.stage3_llm as stage3_llm
from pipeline.orchestrator import Document, RunOptions, run_document


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    # Stage 2c of the select mode: with its model, it proposes candidates that the model mock does not answer for.
    monkeypatch.setattr("pipeline.ttp_retrieval.retrieval_available", lambda: False)


def _opts(**kw) -> RunOptions:
    kw = {"consensus": False, "verify_ttps": False, **kw}
    return RunOptions(document_relations=False, llm_parallelism=1, verify_relationships=False,
                      disabled=frozenset({"2f"}), **kw)


# ── 3e: a second pass that breaks costs its own result only ──────────────────

@pytest.fixture
def _consensus(monkeypatch):
    monkeypatch.setattr("pipeline.stage3e_consensus.consensus_provider", lambda: "second")


@pytest.mark.parametrize("where", ["call", "reconcile"])
def test_a_broken_second_pass_keeps_the_primary_result(where, _consensus, mock_llm, sample_cti_text, monkeypatch):
    alone = run_document(Document(text=sample_cti_text), _opts())
    assert alone.llm_result.relationships
    real = stage3_llm.enrich_chunk

    def boom(*args, **kwargs):
        raise ValueError("second pass")

    if where == "call":
        monkeypatch.setattr(stage3_llm, "enrich_chunk",
                            lambda *a, provider=None, **k: boom() if provider == "second"
                            else real(*a, provider=provider, **k))
    else:
        monkeypatch.setattr(stage3_llm, "enrich_chunk", lambda *a, provider=None, **k: real(*a, **k))
        monkeypatch.setattr("pipeline.stage3e_consensus.reconcile", boom)
    result = run_document(Document(text=sample_cti_text), _opts(consensus=True))

    assert ([(r.source_value, r.relationship_type, r.target_value) for r in result.llm_result.relationships]
            == [(r.source_value, r.relationship_type, r.target_value) for r in alone.llm_result.relationships])
    assert result.outcome("3").counts["failed_chunks"] == 0
    assert result.outcome("3").counts["retried_chunks"] == 0
    assert result.outcome("3e").counts["unanswered"] >= 1


def test_a_cancelled_job_still_stops_during_the_second_pass(_consensus, mock_llm, sample_cti_text, monkeypatch):
    real = stage3_llm.enrich_chunk

    def fake(*args, provider=None, **kwargs):
        if provider == "second":
            raise TimeoutError("job over its time")
        return real(*args, provider=provider, **kwargs)
    monkeypatch.setattr(stage3_llm, "enrich_chunk", fake)
    with pytest.raises(TimeoutError):
        run_document(Document(text=sample_cti_text), _opts(consensus=True))


# ── The counters of the stage report ─────────────────────────────────────────

def test_a_proposal_without_a_known_id_is_in_the_stage_report(mock_llm, mock_llm_response, sample_cti_text,
                                                              monkeypatch):
    from pipeline import stage3c_mitre
    monkeypatch.setattr(stage3c_mitre, "_load_index", lambda: None)      # no index: no id is known
    monkeypatch.setitem(mock_llm_response, "ttps", [
        {"technique_name": "Invented behaviour", "mitre_id": "T9999", "evidence_text": "did something"}])
    mock_llm.return_value = json.dumps(mock_llm_response)
    result = run_document(Document(text=sample_cti_text), _opts(verify_ttps=True, ttp_mode="select"))
    stage = result.outcome("3f")
    assert stage.counts["proposals_without_id"] >= 1
    assert "without an id the ATT&CK index holds" in stage.reason


@pytest.mark.parametrize(("campaign", "kept_on_one_word"), [("SolarWinds Winter Descriptor", 1), (None, 0)])
def test_a_campaign_kept_on_one_word_is_in_the_stage_report(campaign, kept_on_one_word, mock_llm, mock_llm_response,
                                                            sample_cti_text, monkeypatch):
    monkeypatch.setitem(mock_llm_response, "campaign_name", campaign)
    mock_llm.return_value = json.dumps(mock_llm_response)
    stage = run_document(Document(text=sample_cti_text), _opts()).outcome("3")
    assert stage.counts["campaign_keyword_fallback"] == kept_on_one_word
    assert ("a campaign name kept on one word" in stage.reason) == bool(kept_on_one_word)
