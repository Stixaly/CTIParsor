"""Issue #1117 — extract_anchor() reads an HTML file's publication metadata;
when that read fails it notes "HTML publication metadata unreadable: <Type>"
via ingestion_record().  The orchestrator called extract_anchor() after the
ingestion_record() block had closed, so the note was dropped and Stage 1 was
reported `ran` (ADR-0104: a stage that ran on less than it needed is
`degraded`, with the reason).

The fix keeps a record open around extract_anchor() and folds its notes into
the Stage 1 outcome.
"""
from __future__ import annotations

from contextlib import contextmanager

import pytest

from pipeline.orchestrator import DEGRADED, Document, RunOptions, run_document


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)


def _opts(**kw) -> RunOptions:
    kw.setdefault("disabled", frozenset({"2f"}))
    kw.setdefault("verify_relationships", False)
    kw.setdefault("verify_ttps", False)
    return RunOptions(consensus=False, document_relations=False, llm_parallelism=1, **kw)


@contextmanager
def _ocr_record(summary: dict):
    yield summary


def _read_as(monkeypatch, text: str, summary: dict) -> None:
    monkeypatch.setattr("pipeline.stage1_ingestion.ingest", lambda path: text)
    monkeypatch.setattr("pipeline.stage1_ingestion.ocr_summary", lambda: _ocr_record(summary))


def _boom(html: str):
    raise RuntimeError("corrupt metadata")


def test_unreadable_html_publication_metadata_degrades_stage_1_with_the_reason(
        tmp_path, monkeypatch, mock_llm, sample_cti_text):
    _read_as(monkeypatch, sample_cti_text, {})
    monkeypatch.setattr("pipeline.stage1_ingestion.html_publication_candidates", _boom)
    page = tmp_path / "report.html"
    page.write_text("<html><body><p>APT29 used SUNBURST.</p></body></html>", encoding="utf-8")

    result = run_document(Document(file_path=str(page)), _opts())

    stage1 = result.outcome("1")
    assert stage1.status == DEGRADED
    assert "HTML publication metadata unreadable: RuntimeError" in stage1.reason
    assert any("HTML publication metadata unreadable: RuntimeError" in note
               for note in stage1.details["ingestion_notes"])


def test_a_readable_html_page_keeps_stage_1_ran(tmp_path, monkeypatch, mock_llm, sample_cti_text):
    _read_as(monkeypatch, sample_cti_text, {})
    page = tmp_path / "report.html"
    page.write_text(
        "<html><head><meta property='article:published_time' content='2024-07-14T08:30:00Z'>"
        "</head><body><p>APT29 used SUNBURST.</p></body></html>", encoding="utf-8")

    result = run_document(Document(file_path=str(page)), _opts())

    stage1 = result.outcome("1")
    assert stage1.status == "ran"
    assert "ingestion_notes" not in (stage1.details or {})
