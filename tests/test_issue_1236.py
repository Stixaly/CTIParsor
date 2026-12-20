"""pipeline/orchestrator.py — an unexpected exception raised while enriching ONE
chunk is a failed chunk (second try, then a note in failed_chunks, #969), not a
failed run (issue #1236).

Control flow raised inside a chunk's call still stops the whole run, though:
check_timeout's TimeoutError, the worker's JobCancelled (#1150) and a hook's
RunAborted are re-raised, and KeyboardInterrupt is a BaseException the chunk
handler never catches.

The LLM is the `mock_llm` fixture (conftest); `enrich_chunk` itself is patched
so it really raises on chosen calls — with llm_parallelism=1 the first pass
calls it once per chunk, in chunk order, so call 2 is chunk 2 and call 4 is its
#969 second try — while the other chunks run the real (mocked) enrichment.
"""
import pytest

import pipeline.stage3_llm as stage3_llm
from pipeline.orchestrator import Document, RunAborted, RunOptions, run_document


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)


def _opts(**kw) -> RunOptions:
    """Fixed options: nothing read from the developer's .env."""
    kw.setdefault("disabled", frozenset({"2f"}))   # the CVE cache needs a database
    kw.setdefault("verify_relationships", False)
    kw.setdefault("verify_ttps", False)
    return RunOptions(consensus=False, document_relations=False, llm_parallelism=1, **kw)


def _long_text(sample: str, n_chunks: int) -> str:
    """A report of about n_chunks Stage 1 chunks, each worth sending to the LLM."""
    para = (sample + " ") * 8
    return "\n\n".join(f"Section {i}. {para}" for i in range(n_chunks))


def _enrich_chunk_raising_on_calls(monkeypatch, calls: set[int], exc: Exception) -> None:
    """Patch `enrich_chunk` so it raises `exc` on the given 1-based call numbers
    (with llm_parallelism=1 the first pass calls it once per chunk in chunk
    order; a #969 second try is a later call).  The other calls run the real
    enrichment, so the `mock_llm` fixture answers them."""
    real = stage3_llm.enrich_chunk
    state = {"n": 0}

    def fake(chunk, *args, **kwargs):
        state["n"] += 1
        if state["n"] in calls:
            raise exc
        return real(chunk, *args, **kwargs)

    monkeypatch.setattr(stage3_llm, "enrich_chunk", fake)


def _enrich_chunk_always_raising(monkeypatch, exc: Exception) -> None:
    def fake(chunk, *args, **kwargs):
        raise exc

    monkeypatch.setattr(stage3_llm, "enrich_chunk", fake)


# ── A crash in one chunk: failed_chunks, not a failed run ────────────────────

def test_an_exception_in_one_chunk_makes_it_a_failed_chunk_not_a_failed_run(
        mock_llm, mock_llm_response, sample_cti_text, monkeypatch):
    # A 3-chunk document: call 2 is chunk 2's first enrichment, call 4 its #969
    # second try — both raise ValueError.
    _enrich_chunk_raising_on_calls(monkeypatch, {2, 4}, ValueError("boom in chunk"))
    result = run_document(Document(text=_long_text(sample_cti_text, 3)), _opts())
    stage3 = result.outcome("3")

    assert len(result.chunks) == 3
    assert stage3.status == "ran"                       # the run did not fail, the report was built
    assert result.outcome("4").status == "ran"
    assert stage3.counts["llm_calls"] == 3
    assert mock_llm.call_count == 2                     # chunk 2 raised before any provider call
    assert stage3.counts["extraction_ok"] == 2          # the two other chunks are there
    assert result.llm_result.campaign_name == "SolarWinds Supply Chain"
    assert (stage3.counts["failed_chunks"], stage3.counts["retried_chunks"],
            stage3.counts["recovered_chunks"]) == (1, 1, 0)
    assert "1 passage(s) not analysed by the model (chunks 2)" in stage3.reason
    [failed] = stage3.details["failed_chunks"]
    assert failed["chunk"] == 2
    assert failed["reason"] == "exception: ValueError"
    assert failed["chars"] == len(result.chunks[1])
    position = result.text.find(result.chunks[1][:200])
    assert failed["start"] == (position if position >= 0 else None)


def test_an_exception_in_one_chunk_is_retried_once_like_969(
        mock_llm, mock_llm_response, sample_cti_text, monkeypatch):
    # The crash happens only on chunk 2's first call (call 2): the #969 second
    # try (call 4) runs the real enrichment and recovers the chunk.
    _enrich_chunk_raising_on_calls(monkeypatch, {2}, ValueError("boom once"))
    result = run_document(Document(text=_long_text(sample_cti_text, 3)), _opts())
    stage3 = result.outcome("3")

    assert stage3.status == "ran"
    assert stage3.details["failed_chunks"] == []
    assert (stage3.counts["failed_chunks"], stage3.counts["retried_chunks"],
            stage3.counts["recovered_chunks"]) == (0, 1, 1)
    assert stage3.counts["extraction_ok"] == 3
    assert mock_llm.call_count == 3
    assert "not analysed" not in stage3.reason


# ── Control flow raised inside a chunk's call still stops the run ────────────

def test_a_timeout_raised_inside_a_chunk_still_stops_the_run(mock_llm, sample_cti_text, monkeypatch):
    _enrich_chunk_always_raising(monkeypatch, TimeoutError("Job timeout exceeded"))
    with pytest.raises(TimeoutError):
        run_document(Document(text=sample_cti_text), _opts())


def test_a_job_cancelled_raised_inside_a_chunk_still_stops_the_run(mock_llm, sample_cti_text, monkeypatch):
    from api.worker import JobCancelled

    _enrich_chunk_always_raising(monkeypatch, JobCancelled("the job was cancelled"))
    with pytest.raises(JobCancelled):
        run_document(Document(text=sample_cti_text), _opts())


def test_a_run_aborted_raised_inside_a_chunk_still_stops_the_run(mock_llm, sample_cti_text, monkeypatch):
    _enrich_chunk_always_raising(monkeypatch, RunAborted())
    with pytest.raises(RunAborted):
        run_document(Document(text=sample_cti_text), _opts())


def test_a_keyboard_interrupt_raised_inside_a_chunk_still_stops_the_run(mock_llm, sample_cti_text, monkeypatch):
    _enrich_chunk_always_raising(monkeypatch, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        run_document(Document(text=sample_cti_text), _opts())
