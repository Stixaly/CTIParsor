"""What became of the document-level relation pass is in the stage report (#1403).

An empty result used to be recorded as `ran` whether the model found nothing,
was never asked or never answered.  The provider is simulated under
`_call_anthropic_impl`, so the retry and counting code around it is the real one.
"""
import json

import pytest

from evaluation.funnel import _stage_entry
from models.schemas import EntityType, RawEntity
from pipeline import llm_stats
from pipeline import stage3_llm as s3
from pipeline.orchestrator import Document, RunAborted, RunOptions, StageRequired, run_document

# Long enough for its passage to be sent: a short one is skipped (chunk_has_signals).
_REPORT = ("APT29 deployed SUNBURST malware against SolarWinds targets. The intrusion started with an update that the "
           "vendor had signed, and it stayed unnoticed for several months.\n\nThe C2 server was 185.220.101.45.")
_REL = {"source_value": "APT29", "relationship_type": "uses", "target_value": "SUNBURST", "confidence": 0.9,
        "evidence_text": "APT29 deployed SUNBURST malware against SolarWinds targets.",
        "evidence_label": "observed"}
_CHUNK = json.dumps({"threat_actors": ["APT29"], "malware_families": ["SUNBURST"], "relationships": [_REL]})


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)


@pytest.fixture
def provider(monkeypatch):
    """A provider whose chunk answers are fine; `state["doc"]` is the document
    pass's: a text, or an exception to raise.  `state["doc_calls"]` counts its calls."""
    state = {"doc": "", "doc_calls": 0, "chunk": _CHUNK}

    def impl(system, user, max_tokens=None):
        if not system.startswith(s3._DOC_RELATIONS_SYSTEM_PROMPT):
            return state["chunk"]
        state["doc_calls"] += 1
        if isinstance(state["doc"], BaseException):
            raise state["doc"]
        return state["doc"]

    monkeypatch.setattr(s3, "_PROVIDER", "anthropic")
    monkeypatch.setattr(s3, "_provider_ready", lambda provider=None: True)
    monkeypatch.setattr(s3, "_call_anthropic_impl", impl)
    return state


def _run(text=_REPORT, **kw):
    # Nothing read from the developer's .env; the CVE cache (2f) needs a database.
    return run_document(Document(text=text), RunOptions(
        disabled=frozenset({"2f"}), consensus=False, llm_parallelism=1, verify_relationships=False,
        verify_ttps=False, verify_types=False, two_pass_relations=False, document_relations=True, **kw))


def _job_cancelled():
    from api.worker import JobCancelled
    return JobCancelled("cancelled")


def _doc(result) -> dict:
    return next(s for s in result.stage_report() if s["stage"] == "3doc")


def _pairs(result) -> set:
    return {(r.source_value, r.target_value) for r in result.llm_result.relationships}


@pytest.mark.parametrize(("answer", "outcome", "reason"), [
    (RuntimeError("Error code: 400 - secret-host"), "request_failed", "provider request failed (RuntimeError)"),
    ("", "empty_answer", "the model gave an empty answer"),
    ("I cannot help with that.", "unreadable_answer", "the model's answer could not be read"),
])
def test_a_pass_without_a_usable_answer_failed_and_the_passages_are_kept(provider, answer, outcome, reason):
    provider["doc"] = answer
    before = llm_stats.snapshot()
    result = _run()
    entry = _doc(result)
    assert (entry["status"], entry["outcome"]) == ("failed", outcome)
    assert entry["reason"].startswith(reason) and "those of each passage are kept" in entry["reason"]
    assert "secret-host" not in entry["reason"]
    assert result.outcome("3").status == "ran"
    assert ("APT29", "SUNBURST") in _pairs(result)
    # One request, not repeated, and counted as one.
    assert provider["doc_calls"] == 1
    delta = llm_stats.delta(before, llm_stats.snapshot())
    assert delta.get("provider_calls", 0) == 1 + len(result.chunks)
    assert delta.get("provider_failures", 0) == (outcome == "request_failed")


def test_a_valid_empty_answer_ran_and_found_none(provider):
    provider["doc"] = '{"relationships": []}'
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"]) == ("ran", "none_found")
    assert entry["counts"] == {"relationships": 0, "proposed": 0}
    assert entry["reason"] == "the model found no relationship"


def test_proposals_the_checks_removed_are_not_an_empty_answer(provider):
    provider["doc"] = json.dumps({"relationships": [
        {**_REL, "source_value": "Nowhere Bear", "target_value": "GhostLoader"}]})
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"]) == ("ran", "all_removed")
    assert entry["counts"] == {"relationships": 0, "proposed": 1}
    assert entry["dropped_by_3b"]


def test_proposals_that_fail_the_schema_are_not_an_empty_answer(provider):
    provider["doc"] = '{"relationships": [{"source_value": "APT29"}]}'
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"]) == ("ran", "all_removed")


def test_a_valid_answer_ran_without_a_warning(provider):
    provider["doc"] = json.dumps({"relationships": [_REL]})
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"], entry["reason"]) == ("ran", "relationships", "")
    assert entry["counts"] == {"relationships": 1, "proposed": 1}
    assert entry["answer_cut"] is False


def test_a_report_cut_by_the_input_ceiling_still_says_what_was_read(provider, monkeypatch):
    monkeypatch.setattr(s3, "_DOC_MAX_PROMPT_LENGTH", 2_000)
    text = "\n\n".join([_REPORT] * 60)
    provider["doc"] = '{"relationships": []}'
    entry = _doc(_run(text))
    assert (entry["status"], entry["outcome"]) == ("ran", "none_found")
    assert entry["partial_reads"][0]["read"] < entry["partial_reads"][0]["total"]
    # Without an answer nothing was read, not even the part that was sent.
    provider["doc"] = ""
    assert "partial_reads" not in _doc(_run(text))


def test_an_answer_cut_before_its_first_relationship_is_not_none_found(provider, monkeypatch):
    provider["doc"] = '{"relationships": [{"source_value": "AP'
    monkeypatch.setattr(llm_stats, "last_call_at_ceiling", lambda: True)
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"], entry["answer_cut"]) == ("failed", "unreadable_answer", True)


def test_an_empty_answer_at_the_output_limit_says_so(provider, monkeypatch):
    monkeypatch.setattr(llm_stats, "last_call_at_ceiling", lambda: True)
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"], entry["answer_cut"]) == ("failed", "empty_answer", True)
    assert entry["reason"].startswith("the model reached the output limit before it answered")


def test_an_answer_cut_after_a_closed_empty_list_found_none(provider, monkeypatch):
    provider["doc"] = '{"relationships": [], "note": "no rel'
    monkeypatch.setattr(llm_stats, "last_call_at_ceiling", lambda: True)
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"], entry["answer_cut"]) == ("ran", "none_found", True)


def test_the_cut_is_the_document_answers_not_the_verifications(provider, monkeypatch):
    """Stage 3d calls the provider after this pass: its own cut is not this one's."""
    provider["doc"] = json.dumps({"relationships": [_REL]})

    def verify(text, result, call, **kwargs):
        llm_stats.record_call(at_ceiling=True)
        return result

    monkeypatch.setattr("pipeline.stage3d_verify.verify_relationships", verify)
    s3.enrich_document_relations(_REPORT, [RawEntity(value="APT29", entity_type=EntityType.THREAT_ACTOR,
                                                     source="gazetteer")], verify_rels=True)
    assert llm_stats.last_call_at_ceiling() is True
    assert s3.document_pass_outcome().answer_cut is False


def test_an_answer_cut_after_a_relationship_keeps_it_and_says_so(provider, monkeypatch):
    provider["doc"] = '{"relationships": [' + json.dumps(_REL) + ', {"source_value": "AP'
    monkeypatch.setattr(llm_stats, "last_call_at_ceiling", lambda: True)
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"], entry["answer_cut"]) == ("ran", "relationships", True)
    assert "cut at the output limit" in entry["reason"]


def test_without_an_entity_no_call_is_made(provider):
    provider["chunk"] = '{"relationships": []}'
    entry = _doc(_run("The weather was mild and the harbour was quiet."))
    assert (entry["status"], entry["outcome"]) == ("ran", "no_entities")
    assert provider["doc_calls"] == 0


def test_a_provider_that_is_not_ready_is_skipped_without_a_call(provider, monkeypatch):
    real = s3.enrich_document_relations

    def no_longer_ready(*args, **kwargs):
        monkeypatch.setattr(s3, "_provider_ready", lambda provider=None: False)
        return real(*args, **kwargs)

    monkeypatch.setattr(s3, "enrich_document_relations", no_longer_ready)
    entry = _doc(_run())
    assert (entry["status"], entry["outcome"]) == ("skipped", "provider_not_ready")
    assert provider["doc_calls"] == 0


def test_an_unexpected_error_keeps_the_passages(provider, monkeypatch):
    def crash(*args, **kwargs):
        raise KeyError("secret-host")

    monkeypatch.setattr(s3, "enrich_document_relations", crash)
    result = _run()
    entry = _doc(result)
    assert (entry["status"], entry["outcome"]) == ("failed", "exception")
    assert entry["reason"].startswith("exception: KeyError:") and "secret-host" not in entry["reason"]
    assert ("APT29", "SUNBURST") in _pairs(result)


@pytest.mark.parametrize("make_stop", [
    lambda: TimeoutError("job timeout"), lambda: RunAborted("lease taken"), _job_cancelled])
def test_an_order_to_stop_is_not_a_failed_pass(provider, monkeypatch, make_stop):
    stop = make_stop()

    def stopped(*args, **kwargs):
        raise stop

    monkeypatch.setattr(s3, "enrich_document_relations", stopped)
    with pytest.raises(type(stop)):
        _run()


def test_an_exit_without_an_outcome_does_not_read_as_a_search(provider, monkeypatch):
    monkeypatch.setattr(s3, "enrich_document_relations", lambda *a, **k: s3.LLMEnrichmentResult())
    monkeypatch.setattr(s3, "document_pass_outcome", lambda: None)
    assert _doc(_run())["status"] == "failed"


def test_a_required_pass_without_an_answer_stops_the_run(provider):
    with pytest.raises(StageRequired):
        _run(required=frozenset({"3doc"}))


def test_the_outcome_of_one_call_never_describes_the_next(provider, monkeypatch):
    s3.enrich_document_relations(_REPORT, [])
    assert s3.document_pass_outcome().kind == "no_entities"

    def crash(provider=None):
        raise KeyError

    monkeypatch.setattr(s3, "_provider_ready", crash)
    with pytest.raises(KeyError):
        s3.enrich_document_relations(_REPORT, [])
    assert s3.document_pass_outcome() is None


def test_the_evaluation_trace_carries_the_outcome(provider):
    stored = json.loads(json.dumps({"stages": _run().stage_report()}))
    entry = _stage_entry(stored, "3doc")
    assert (entry["status"], entry["outcome"]) == ("failed", "empty_answer")
