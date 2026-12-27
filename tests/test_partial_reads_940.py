"""A stage that read only part of a document says so in the stage report (#940, ADR-0110).

Every bound that makes a stage read a prefix or a sample instead of the whole
document (docs/pipeline.md lists them) records a `partial_reads` entry on its
stage outcome when it actually cuts: bound, read / total, limit, and the env
var that sets it.  A document under every bound produces no entry.  The LLM is
the `mock_llm` fixture (conftest).
"""
import json
from types import SimpleNamespace

import pytest

from pipeline import stage1f_figures, stage2_extraction, stage2c_ttp_semantic, stage3_llm
from pipeline.orchestrator import (
    DEGRADED,
    RAN,
    Document,
    RunOptions,
    StageOutcome,
    run_document,
)
from pipeline.partial_reads import PartialRead, partial_read


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)


def _opts(**kw) -> RunOptions:
    """Fixed options: nothing read from the developer's .env."""
    kw.setdefault("disabled", frozenset({"2f"}))   # the CVE cache needs a database
    kw.setdefault("verify_relationships", False)
    kw.setdefault("verify_ttps", False)
    kw.setdefault("document_relations", False)
    return RunOptions(consensus=False, llm_parallelism=1, **kw)


def _long_text(n_chars: int) -> str:
    """A report of about n_chars characters, in paragraphs so Stage 1 chunks it."""
    para = ("APT29 used SUNBURST against SolarWinds. " * 20).strip()
    return "\n\n".join([para] * (n_chars // len(para) + 1))[:n_chars]


class _FakeDoc:
    ents: list = []


def _fake_nlp(monkeypatch, seen: list) -> None:
    """spaCy off (SKIP_HEAVY_MODELS) but present: record how much text it is given."""
    def nlp(text: str):
        seen.append(len(text))
        return _FakeDoc()
    monkeypatch.setattr(stage2_extraction, "_nlp", nlp)


# ── The signal's shape ───────────────────────────────────────────────────────

def test_partial_read_is_none_when_the_bound_does_not_cut():
    assert partial_read("b", "l", "characters", read=10, total=10, limit=100) is None
    pr = partial_read("b", "spaCy NER", "characters", read=100, total=412, limit=100,
                      env="SPACY_MAX_TEXT_CHARS")
    assert pr is not None
    assert pr.message() == "spaCy NER read 100 of 412 characters (SPACY_MAX_TEXT_CHARS=100)"
    d = pr.as_dict()
    assert d["bound"] == "b" and d["read"] == 100 and d["total"] == 412 and d["env"] == "SPACY_MAX_TEXT_CHARS"
    assert d["message"] == pr.message()


def test_stage_outcome_omits_partial_reads_when_nothing_was_cut():
    d = StageOutcome("2", RAN).as_dict()
    assert "partial_reads" not in d
    pr = PartialRead("spacy_max_chars", "spaCy NER", "characters", 100, 412, 100, "SPACY_MAX_TEXT_CHARS")
    d = StageOutcome("2", RAN, partial_reads=[pr.as_dict()]).as_dict()
    assert d["partial_reads"][0]["bound"] == "spacy_max_chars"


# ── Stage 2: the spaCy character cap ─────────────────────────────────────────

def test_the_spacy_cap_is_reported_when_it_cuts(monkeypatch):
    seen: list[int] = []
    _fake_nlp(monkeypatch, seen)
    monkeypatch.setattr(stage2_extraction, "_SPACY_MAX_TEXT_CHARS", 1_000)
    text = _long_text(5_000)
    stage2_extraction.extract_entities(text)
    assert seen == [1_000]                       # only the prefix was parsed
    pr = stage2_extraction.ner_partial_read()
    assert pr is not None and pr.bound == "spacy_max_chars"
    assert pr.read == 1_000 and pr.total == 5_000 and pr.limit == 1_000
    assert pr.env == "SPACY_MAX_TEXT_CHARS"


def test_a_text_under_the_spacy_cap_produces_no_warning(monkeypatch):
    _fake_nlp(monkeypatch, [])
    monkeypatch.setattr(stage2_extraction, "_SPACY_MAX_TEXT_CHARS", 100_000)
    stage2_extraction.extract_entities("APT29 used SUNBURST.")
    assert stage2_extraction.ner_partial_read() is None


def test_a_run_reports_the_spacy_cut_in_the_stage_report(monkeypatch, mock_llm, tmp_path):
    seen: list[int] = []
    _fake_nlp(monkeypatch, seen)
    # Every Stage 1 chunk (max 5 000 chars) is above this cap, so each cut is summed.
    monkeypatch.setattr(stage2_extraction, "_SPACY_MAX_TEXT_CHARS", 100)
    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=_long_text(20_000), original_filename="r.txt", output_path=str(out)),
        _opts(),
    )
    assert seen and max(seen) == 100
    outcome = result.outcome("2")
    assert outcome is not None and outcome.status in (RAN, DEGRADED)
    assert len(outcome.partial_reads) == 1
    entry = outcome.partial_reads[0]
    assert entry["bound"] == "spacy_max_chars"
    assert entry["read"] == 100 * len(result.chunks)
    assert entry["total"] == sum(len(c) for c in result.chunks)
    assert entry["total"] > entry["read"]
    assert "spaCy" in entry["message"] and "SPACY_MAX_TEXT_CHARS" in entry["message"]
    # the stored report carries the entry, and only on stage 2
    report = {o["stage"]: o for o in result.stage_report()}
    assert report["2"]["partial_reads"][0]["bound"] == "spacy_max_chars"
    assert all("partial_reads" not in o for s, o in report.items() if s != "2")


# ── Stage 3doc: the document-level prompt ceiling ────────────────────────────

def test_3doc_reports_the_ceiling_cut_in_the_stage_report(monkeypatch, mock_llm, tmp_path):
    monkeypatch.setattr(stage3_llm, "_DOC_MAX_PROMPT_LENGTH", 2_000)
    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=_long_text(20_000), original_filename="r.txt", output_path=str(out)),
        _opts(document_relations=True),
    )
    outcome = result.outcome("3doc")
    assert outcome is not None and outcome.status == RAN
    assert len(outcome.partial_reads) == 1
    entry = outcome.partial_reads[0]
    assert entry["bound"] == "llm_doc_max_prompt_length"
    assert entry["env"] == "LLM_DOC_MAX_PROMPT_LENGTH" and entry["limit"] == 2_000
    assert entry["read"] < entry["total"] == len(result.text)
    assert "3doc" in entry["message"]


def test_3doc_under_the_ceiling_produces_no_warning(monkeypatch, mock_llm, tmp_path, sample_cti_text):
    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=sample_cti_text, original_filename="r.txt", output_path=str(out)),
        _opts(document_relations=True),
    )
    assert result.outcome("3doc").status == RAN
    assert not result.outcome("3doc").partial_reads
    assert all("partial_reads" not in o for o in result.stage_report())


# ── Stage 1f: the figure cap ─────────────────────────────────────────────────

def _fake_backend():
    return SimpleNamespace(name="fake", model="fake-model", max_concurrency=1,
                           read_figure=lambda png, prompt="": stage1f_figures.FigureRead(
                               kind="unread", verbatim_text=[], edges=[], iocs=[],
                               provider="fake", model="fake-model", elapsed_s=0.0,
                               error="test"))


def test_the_figure_cap_is_reported_when_it_cuts(monkeypatch, tmp_path):
    monkeypatch.setattr(stage1f_figures, "_max_figures", lambda: 2)
    monkeypatch.setattr(stage1f_figures, "find_figures",
                        lambda pdf: [stage1f_figures.FigureCandidate(page=1, bbox=(0, 0, 10, 10), area_ratio=0.5)
                                     for _ in range(5)])
    monkeypatch.setattr(stage1f_figures, "render_crop", lambda pdf, cand, dpi: b"png")
    monkeypatch.setattr(stage1f_figures, "_context_bands",
                        lambda pdf, cands: {i: "" for i in range(len(cands))})
    reads = stage1f_figures.read_figures(tmp_path / "x.pdf", _fake_backend(), cache=None)
    assert len(reads) == 2
    pr = stage1f_figures.figures_partial_read()
    assert pr is not None and pr.bound == "figures_max_read"
    assert pr.read == 2 and pr.total == 5 and pr.limit == 2 and pr.env == "FIGURES_MAX_READ"


def test_under_the_figure_cap_no_warning(monkeypatch, tmp_path):
    monkeypatch.setattr(stage1f_figures, "_max_figures", lambda: 40)
    monkeypatch.setattr(stage1f_figures, "find_figures",
                        lambda pdf: [stage1f_figures.FigureCandidate(page=1, bbox=(0, 0, 10, 10), area_ratio=0.5)])
    monkeypatch.setattr(stage1f_figures, "render_crop", lambda pdf, cand, dpi: b"png")
    monkeypatch.setattr(stage1f_figures, "_context_bands",
                        lambda pdf, cands: {i: "" for i in range(len(cands))})
    stage1f_figures.read_figures(tmp_path / "x.pdf", _fake_backend(), cache=None)
    assert stage1f_figures.figures_partial_read() is None


def test_a_run_reports_the_figure_cut_on_stage_1f(monkeypatch, mock_llm, tmp_path, sample_cti_text):
    from pipeline import vlm
    from pipeline.partial_reads import partial_read as _pr
    monkeypatch.setenv("VISION_PROVIDER", "fake")
    monkeypatch.setattr(vlm, "vision_provider_name", lambda: "fake")
    monkeypatch.setattr(vlm, "get_backend", lambda: _fake_backend())
    monkeypatch.setattr(vlm, "skip_reason", lambda: None)

    def fake_read_figures(pdf, backend, **kw):
        stage1f_figures._figures_read.set(_pr(
            "figures_max_read", "figure reading", "figures",
            read=40, total=57, limit=40, env="FIGURES_MAX_READ"))
        return []
    monkeypatch.setattr(stage1f_figures, "read_figures", fake_read_figures)
    monkeypatch.setattr(stage1f_figures, "map_verbatim", lambda reads, refang: reads)
    monkeypatch.setattr(stage1f_figures, "inject_append", lambda text, reads: (text, []))
    monkeypatch.setattr(stage1f_figures, "count_unexpected_kind", lambda reads: 0)
    monkeypatch.setattr(stage1f_figures, "find_figures_error", lambda: None)

    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=sample_cti_text, original_filename="r.txt",
                 figure_pdf=tmp_path / "r.pdf", output_path=str(out)),
        _opts(),
    )
    outcome = result.outcome("1f")
    assert outcome is not None and outcome.status == RAN
    assert outcome.partial_reads[0]["bound"] == "figures_max_read"
    assert outcome.partial_reads[0]["read"] == 40 and outcome.partial_reads[0]["total"] == 57


# ── Stage 2c: the candidate cap ──────────────────────────────────────────────

def test_the_2c_candidate_cap_is_reported_when_it_cuts(monkeypatch):
    monkeypatch.setattr(stage2c_ttp_semantic, "_MAX_CANDIDATES", 3)
    kept = stage2c_ttp_semantic._apply_candidate_cap([f"sentence {i} exploits a flaw." for i in range(10)])
    assert len(kept) == 3
    pr = stage2c_ttp_semantic.candidate_cap_partial_read()
    assert pr is not None and pr.bound == "ttp_max_candidates"
    assert pr.read == 3 and pr.total == 10 and pr.env == "TTP_MAX_CANDIDATES"


def test_under_the_2c_cap_no_warning(monkeypatch):
    monkeypatch.setattr(stage2c_ttp_semantic, "_MAX_CANDIDATES", 200)
    stage2c_ttp_semantic._apply_candidate_cap(["one sentence exploits a flaw."])
    assert stage2c_ttp_semantic.candidate_cap_partial_read() is None


# ── Stage 2e: GLiNER's token limit ───────────────────────────────────────────

def test_gliner_truncated_chunks_become_a_partial_read(monkeypatch, mock_llm, tmp_path, sample_cti_text):
    from pipeline import stage2e_gliner
    monkeypatch.setattr(stage2e_gliner, "gliner_available", lambda: True)
    monkeypatch.setattr(stage2e_gliner, "gliner_unavailable_reason", lambda: "")
    fake_run = SimpleNamespace(entities=[], chunks=10, unanswered=0, truncated_chunks=3,
                               failure=lambda: None, note=lambda: "3 chunks truncated at 384 tokens")
    monkeypatch.setattr(stage2e_gliner, "run_gliner", lambda text: fake_run)
    monkeypatch.setattr(stage2e_gliner, "_merge_gliner_into", lambda entities, gliner: entities)

    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=sample_cti_text, original_filename="r.txt", output_path=str(out)),
        _opts(),
    )
    outcome = result.outcome("2e")
    assert outcome is not None and outcome.status == RAN
    assert outcome.counts["truncated_chunks"] == 3
    assert len(outcome.partial_reads) == 1
    entry = outcome.partial_reads[0]
    assert entry["bound"] == "gliner_model_token_limit"
    assert entry["read"] == 7 and entry["total"] == 10 and entry["limit"] == 384
    assert entry["env"] is None and "384" in entry["message"]


# ── A document under every bound: no warning anywhere ────────────────────────

def test_a_document_under_every_bound_produces_no_partial_read(mock_llm, tmp_path, sample_cti_text):
    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=sample_cti_text, original_filename="r.txt", output_path=str(out)),
        _opts(document_relations=True),
    )
    assert result.valid is True
    assert all("partial_reads" not in o for o in result.stage_report())
    assert all(not o.partial_reads for o in result.stages)


# ── The stored report is JSON-serialisable as the worker stores it ───────────

def test_the_stage_report_with_a_cut_survives_json_round_trip(monkeypatch, mock_llm, tmp_path):
    _fake_nlp(monkeypatch, [])
    monkeypatch.setattr(stage2_extraction, "_SPACY_MAX_TEXT_CHARS", 100)
    out = tmp_path / "bundle.json"
    result = run_document(
        Document(text=_long_text(8_000), original_filename="r.txt", output_path=str(out)),
        _opts(),
    )
    stored = json.loads(json.dumps({"stage_report": result.stage_report()}))
    entry = next(o for o in stored["stage_report"] if o["stage"] == "2")
    assert entry["partial_reads"][0]["bound"] == "spacy_max_chars"


# ── No stale cut across calls (a long-lived worker runs many jobs) ───────────

def test_3doc_early_returns_clear_a_previous_cut(monkeypatch, mock_llm):
    """#940 review: a cut recorded by one call must not be readable after a call
    that returns early (provider not ready, no known entities)."""
    from models.schemas import EntityType, RawEntity
    ents = [RawEntity(value="APT29", entity_type=EntityType.THREAT_ACTOR, source="gazetteer")]
    monkeypatch.setattr(stage3_llm, "_DOC_MAX_PROMPT_LENGTH", 500)
    monkeypatch.setattr(stage3_llm, "_provider_ready", lambda provider=None: True)
    stage3_llm.enrich_document_relations(_long_text(5_000), ents)
    assert stage3_llm.document_partial_read() is not None

    # Provider not ready: early return, the previous cut must be gone.
    monkeypatch.setattr(stage3_llm, "_provider_ready", lambda provider=None: False)
    stage3_llm.enrich_document_relations(_long_text(5_000), ents)
    assert stage3_llm.document_partial_read() is None

    # No known entities: same.
    monkeypatch.setattr(stage3_llm, "_provider_ready", lambda provider=None: True)
    stage3_llm.enrich_document_relations(_long_text(5_000), [])
    assert stage3_llm.document_partial_read() is None


def test_detect_ttps_semantic_without_a_model_clears_a_previous_cap_cut(monkeypatch):
    """#940 review: detect_ttps_semantic returning early (no model/corpus) must
    not leave a previous call's candidate-cap cut readable."""
    monkeypatch.setattr(stage2c_ttp_semantic, "_MAX_CANDIDATES", 3)
    stage2c_ttp_semantic._apply_candidate_cap([f"sentence {i} exploits a flaw." for i in range(10)])
    assert stage2c_ttp_semantic.candidate_cap_partial_read() is not None
    monkeypatch.setattr(stage2c_ttp_semantic, "_load_model", lambda: None)
    monkeypatch.setattr(stage2c_ttp_semantic, "_load_corpus", lambda: None)
    assert stage2c_ttp_semantic.detect_ttps_semantic("any text at all") == []
    assert stage2c_ttp_semantic.candidate_cap_partial_read() is None


# ── Stage 2c select mode: the per-chunk candidate cap (TTP_CANDIDATES_PER_CHUNK)

class _FakeRetriever:
    """One row of `k` distinct techniques per passage, best fused rank first."""

    def rank(self, passages, k=10):
        from pipeline.ttp_retrieval import TtpCandidate
        row = [TtpCandidate(attack_id=f"T1{i:03d}", fused_rank=i + 1, sources=["bm25"])
               for i in range(k)]
        return [list(row) for _ in passages]


class _BoomRetriever:
    def rank(self, passages, k=10):
        raise RuntimeError("retriever down")


_CHUNK = "The actor deployed the malware to exploit the target flaw. " * 3


def test_retrieval_per_chunk_cap_is_reported_when_it_cuts():
    from pipeline import ttp_retrieval
    out = ttp_retrieval.chunk_candidates_with(_FakeRetriever(), [_CHUNK],
                                              k_per_passage=10, max_per_chunk=3, keyword_gate=False)
    assert len(out) == 1 and len(out[0]) == 3
    pr = ttp_retrieval.candidate_cap_partial_read()
    assert pr is not None and pr.bound == "ttp_candidates_per_chunk"
    assert pr.read == 3 and pr.total == 10 and pr.limit == 3
    assert pr.env == "TTP_CANDIDATES_PER_CHUNK"


def test_retrieval_under_the_per_chunk_cap_produces_no_warning():
    from pipeline import ttp_retrieval
    out = ttp_retrieval.chunk_candidates_with(_FakeRetriever(), [_CHUNK],
                                              k_per_passage=10, max_per_chunk=40, keyword_gate=False)
    assert len(out[0]) == 10
    assert ttp_retrieval.candidate_cap_partial_read() is None


def test_retrieval_rank_exception_clears_a_previous_cut():
    from pipeline import ttp_retrieval
    ttp_retrieval.chunk_candidates_with(_FakeRetriever(), [_CHUNK],
                                       k_per_passage=10, max_per_chunk=3, keyword_gate=False)
    assert ttp_retrieval.candidate_cap_partial_read() is not None
    with pytest.raises(RuntimeError):
        ttp_retrieval.chunk_candidates_with(_BoomRetriever(), [_CHUNK],
                                            k_per_passage=10, max_per_chunk=3, keyword_gate=False)
    assert ttp_retrieval.candidate_cap_partial_read() is None


# ── A non-positive bound is clamped to 0 (no negative "read" in the message) ─

def test_a_negative_spacy_cap_is_clamped_to_zero(monkeypatch):
    seen: list[int] = []
    _fake_nlp(monkeypatch, seen)
    monkeypatch.setattr(stage2_extraction, "_SPACY_MAX_TEXT_CHARS", -1)
    text = _long_text(5_000)
    stage2_extraction.extract_entities(text)
    assert seen == [0]                        # nothing was parsed, not a suffix
    pr = stage2_extraction.ner_partial_read()
    assert pr is not None
    assert pr.read == 0 and pr.total == 5_000 and pr.limit == 0
    assert "read 0 of 5,000 characters" in pr.message()
    assert "SPACY_MAX_TEXT_CHARS=0" in pr.message()


def test_a_negative_figures_cap_is_clamped_to_zero(monkeypatch, tmp_path):
    monkeypatch.setattr(stage1f_figures, "_max_figures", lambda: -1)
    monkeypatch.setattr(stage1f_figures, "find_figures",
                        lambda pdf: [stage1f_figures.FigureCandidate(page=1, bbox=(0, 0, 10, 10), area_ratio=0.5)
                                     for _ in range(3)])
    reads = stage1f_figures.read_figures(tmp_path / "x.pdf", _fake_backend(), cache=None)
    assert reads == []
    pr = stage1f_figures.figures_partial_read()
    assert pr is not None
    assert pr.read == 0 and pr.total == 3 and pr.limit == 0
    assert "read 0 of 3 figures" in pr.message()
    assert "FIGURES_MAX_READ=0" in pr.message()


# ── Stage 3, two-pass relations: the pairs past the cap ──────────────────────

@pytest.mark.parametrize(("cap", "cut"), [("1", True), ("500", False)])
def test_the_pairs_past_the_cap_are_a_partial_read_of_stage_3(monkeypatch, mock_llm, tmp_path, cap, cut):
    monkeypatch.setenv("TWO_PASS_RELATIONS", "true")
    monkeypatch.setenv("TWO_PASS_PAIR_CAP", cap)
    names = "APT29, Lazarus Group and Sandworm Team used Mimikatz, Cobalt Strike and PlugX in this campaign."
    text = "\n\n".join([names + " The analysts describe the intrusion in detail."] * 3)
    result = run_document(Document(text=text, original_filename="pairs.txt",
                                   output_path=str(tmp_path / "bundle.json")), _opts())
    report = result.stage_report()
    [stage] = [s for s in report if s["stage"] == "3"]
    pairs = stage["two_pass"]
    assert pairs["pair_candidates"] >= 1
    if not cut:
        assert "partial_reads" not in stage and pairs["pair_over_cap"] == pairs["pair_chunks_capped"] == 0
        return
    [read] = stage["partial_reads"]
    assert (read["bound"], read["read"]) == ("two_pass_pair_cap", pairs["pair_candidates"])
    assert read["total"] == pairs["pair_candidates"] + pairs["pair_over_cap"] > read["read"]
    assert f"{pairs['pair_chunks_capped']} passage(s) cut" in read["message"]
