# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the document structure and section-aware evaluation harness (#965)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.doc_structure_section_eval import (
    DEFAULT_MAX_CHARS,
    DEFAULT_OVERLAP,
    DEFAULT_SEED,
    READER_DOCLING,
    READER_PDFPLUMBER,
    SECTION_DETECTION_REMEDIATION,
    SECTION_INDICATORS,
    SECTION_NARRATIVE,
    SECTION_OTHER,
    SECTION_REFERENCES,
    SECTION_SUMMARY,
    SECTION_TECHNICAL_ANALYSIS,
    SECTION_TYPES,
    SECTION_VICTIMOLOGY,
    DocumentFixture,
    FontSpanMetadata,
    build_synthetic_fixtures,
    chunk_continuous,
    chunk_section_aware,
    classify_section_type,
    detect_headings,
    evaluate_chunking_strategies,
    evaluate_documents,
    evaluate_layout_readers,
    load_input_json,
    render_markdown_report,
    segment_into_sections,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_doc_structure_section.py"


def test_classify_section_type_bilingual_en_fr() -> None:
    """Bilingual EN/FR triggers classify all eight section types accurately."""
    cases = [
        ("Executive Summary", SECTION_SUMMARY),
        ("Résumé exécutif", SECTION_SUMMARY),
        ("Attack Narrative", SECTION_NARRATIVE),
        ("Chronologie de l'attaque", SECTION_NARRATIVE),
        ("Victimology", SECTION_VICTIMOLOGY),
        ("Secteurs ciblés", SECTION_VICTIMOLOGY),
        ("Technical Analysis", SECTION_TECHNICAL_ANALYSIS),
        ("Protocole C2", SECTION_TECHNICAL_ANALYSIS),
        ("Indicators of Compromise", SECTION_INDICATORS),
        ("Indicateurs de compromission", SECTION_INDICATORS),
        ("Detection and Remediation", SECTION_DETECTION_REMEDIATION),
        ("Détection et remédiation", SECTION_DETECTION_REMEDIATION),
        ("References", SECTION_REFERENCES),
        ("RÉFÉRENCES", SECTION_REFERENCES),
        ("Bibliography", SECTION_REFERENCES),
        ("Acknowledgements", SECTION_OTHER),
    ]
    for heading, expected in cases:
        label, trigger = classify_section_type(heading)
        assert label == expected, f"{heading!r} classified as {label!r}, expected {expected!r}"
        if expected != SECTION_OTHER:
            assert trigger is not None


def test_detect_headings_all_styles_and_nested_paths() -> None:
    """All six heading styles are detected with nested heading paths and noise ignored."""
    lines = [
        "Report Title",
        "============",
        "<h2>Technical Analysis</h2>",
        "### C2 Protocol",
        "1.2.1 Persistence",
        "INDICATORS OF COMPROMISE",
        "Defense Notes",
        "Body text with 192.0.2.10 and https://host.example/path",
        "| Col | Val |",
        "|---|---|",
        "| ipv4 | 192.0.2.20 |",
    ]
    font_meta = (FontSpanMetadata(line_index=6, font_size_pt=13.0, is_bold=True, body_font_size_pt=10.0),)
    headings = detect_headings("\n".join(lines), font_meta)

    styles = [h.style for h in headings]
    assert styles == [
        "markdown_setext",
        "html",
        "markdown_atx",
        "numbered",
        "uppercase",
        "font_metadata",
    ]
    by_text = {h.text: h for h in headings}
    assert by_text["Report Title"].heading_path == ("Report Title",)
    assert by_text["Technical Analysis"].heading_path == ("Report Title", "Technical Analysis")
    assert by_text["C2 Protocol"].heading_path == ("Report Title", "Technical Analysis", "C2 Protocol")
    assert by_text["Persistence"].heading_path == ("Report Title", "Technical Analysis", "Persistence")
    assert by_text["INDICATORS OF COMPROMISE"].section_type == SECTION_INDICATORS
    assert by_text["Defense Notes"].section_type == SECTION_DETECTION_REMEDIATION
    assert len(headings) == 6


def test_detect_headings_ignores_code_fences_and_urls() -> None:
    """Fenced code comments and raw URL/IP lines are never promoted to headings."""
    text = (
        "# Real Heading\n"
        "```\n"
        "# Not A Heading\n"
        "UPPERCASE CODE COMMENT\n"
        "```\n"
        "https://example.invalid/not-a-heading\n"
        "203.0.113.15\n"
    )
    headings = detect_headings(text)
    assert [h.text for h in headings] == ["Real Heading"]


def test_chunk_continuous_matches_stage1_chunk_text() -> None:
    """Pure-stdlib continuous chunker mirrors pipeline.stage1_ingestion.chunk_text."""
    from pipeline.stage1_ingestion import chunk_text

    docs = build_synthetic_fixtures(seed=DEFAULT_SEED)
    for doc in docs:
        expected = chunk_text(doc.raw_text, max_chars=900, overlap=120)
        actual = chunk_continuous(doc.raw_text, max_chars=900, overlap=120)
        assert actual == expected, f"Mismatch on {doc.doc_id}"


def test_section_aware_chunker_eliminates_bleed_and_preserves_tables() -> None:
    """Section-aware chunking isolates sections, attaches metadata, and skips references."""
    docs = build_synthetic_fixtures(seed=DEFAULT_SEED)
    en_doc = docs[0]
    _, sections = segment_into_sections(en_doc)
    cont_chunks, sec_chunks, cont_m, sec_m = evaluate_chunking_strategies(
        en_doc, sections, max_chars=900, overlap=120
    )

    assert len(cont_chunks) >= 2
    assert cont_m.cross_section_bleed_count >= 1
    assert cont_m.heading_path_coverage == 0.0

    assert sec_m.cross_section_bleed_count == 0
    assert sec_m.cross_section_bleed_rate == 0.0
    assert sec_m.table_split_count == 0
    assert sec_m.table_split_rate == 0.0
    assert sec_m.heading_path_coverage == 1.0
    assert sec_m.skipped_reference_chunks >= 1
    assert sec_m.emitted_llm_chunks == sec_m.chunk_count - sec_m.skipped_reference_chunks

    for chunk in sec_chunks:
        assert chunk.text.startswith(f"Report: {en_doc.title} | Section: ")
        assert f"[{chunk.section_type}]" in chunk.header_prefix
        assert chunk.section_type in SECTION_TYPES

    assert sec_m.ioc_role_signal_counts_958.get("malicious_candidate", 0) >= 1
    assert sec_m.ioc_role_signal_counts_958.get("reference", 0) >= 1
    assert sec_m.cited_entity_signal_counts_952.get("cited_only_candidate", 0) >= 1


def test_oversized_table_splits_on_row_boundary_and_repeats_header() -> None:
    """Tables larger than max_chars split between rows and repeat header lines."""
    rows = [f"| ipv4 | 192.0.2.{i} | Observed relay node number {i} |" for i in range(1, 21)]
    text = "\n".join(["## Indicators", "", "| Type | Value | Note |", "|---|---|---|", *rows])
    doc = DocumentFixture(
        doc_id="big_table",
        title="Big Table Report",
        language="en",
        raw_text=text,
    )
    _, sections = segment_into_sections(doc)
    chunks = chunk_section_aware(doc, sections, max_chars=320, overlap=40)

    table_chunks = [chunk for chunk in chunks if chunk.has_table]
    assert len(table_chunks) >= 2
    for chunk in table_chunks:
        assert "| Type | Value | Note |" in chunk.text
        assert "|---|---|---|" in chunk.text
        assert chunk.table_split is True


def test_evaluate_documents_metrics_and_determinism() -> None:
    """Synthetic evaluation achieves high accuracy, is deterministic, and sets offline flags."""
    docs_a = build_synthetic_fixtures(seed=123)
    docs_b = build_synthetic_fixtures(seed=123)
    res_a = evaluate_documents(docs_a, max_chars=DEFAULT_MAX_CHARS, overlap=DEFAULT_OVERLAP, seed=123)
    res_b = evaluate_documents(docs_b, max_chars=DEFAULT_MAX_CHARS, overlap=DEFAULT_OVERLAP, seed=123)

    assert res_a.to_dict() == res_b.to_dict()
    assert res_a.real_llm_executed is False
    assert res_a.real_pdf_reader_executed is False
    assert res_a.heading_path_accuracy == 1.0
    assert res_a.section_classification.micro_f1 == 1.0
    assert res_a.skipped_reference_savings_rate is not None
    assert res_a.skipped_reference_savings_rate > 0.0
    assert res_a.section_aware_aggregate.cross_section_bleed_count == 0
    assert res_a.section_aware_aggregate.table_split_count == 0

    rendered = render_markdown_report(res_a)
    assert rendered.startswith("# Document Structure and Section-Aware Chunking Evaluation (#965)")
    assert "Layout-reader comparison scaffold" in rendered


def test_layout_reader_comparison_scaffold() -> None:
    """Layout comparison quantifies inversions, wrapped cell recall, heading recall, and air-gap notes."""
    docs = build_synthetic_fixtures(seed=DEFAULT_SEED)
    metrics = evaluate_layout_readers(docs)
    by_reader = {m.reader: m for m in metrics}

    pdfp = by_reader[READER_PDFPLUMBER]
    docl = by_reader[READER_DOCLING]
    assert pdfp.page_count == 3
    assert docl.page_count == 3
    assert pdfp.reading_order_inversions > docl.reading_order_inversions
    assert docl.reading_order_inversions == 0
    assert (docl.wrapped_table_cell_recall or 0.0) > (pdfp.wrapped_table_cell_recall or 0.0)
    assert (docl.heading_recall or 0.0) > (pdfp.heading_recall or 0.0)
    assert pdfp.dependency_profile["air_gap_ready"] is True
    assert docl.dependency_profile["air_gap_ready"] is False
    assert pdfp.dependency_profile["installed_in_base_runtime"] is True
    assert docl.dependency_profile["installed_in_base_runtime"] is False


def test_load_input_json_valid_and_invalid(tmp_path: Path) -> None:
    """Input JSON loader parses valid documents and rejects malformed payloads cleanly."""
    valid_payload = {
        "seed": 42,
        "max_chars": 800,
        "overlap": 100,
        "documents": [
            {
                "doc_id": "replay_1",
                "title": "Replay Report",
                "language": "en",
                "raw_text": "# Summary\n\nBrief executive overview.\n\n## References\n\nRef A",
                "expected_sections": [
                    {
                        "line_index": 0,
                        "heading_text": "Summary",
                        "heading_path": ["Summary"],
                        "section_type": "summary",
                    }
                ],
                "expected_tables": [],
                "layout_pages": [],
            }
        ],
    }
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps(valid_payload), encoding="utf-8")
    docs, opts = load_input_json(valid_path)
    assert len(docs) == 1
    assert opts == {"seed": 42, "max_chars": 800, "overlap": 100}

    bad_path = tmp_path / "bad.json"
    bad_path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_input_json(bad_path)

    with pytest.raises(ValueError, match="not found"):
        load_input_json(tmp_path / "missing.json")

    bad_type = tmp_path / "bad_type.json"
    bad_type.write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "doc_id": "x",
                        "title": "X",
                        "raw_text": "# Summary",
                        "expected_sections": [
                            {
                                "line_index": 0,
                                "heading_text": "Summary",
                                "heading_path": ["Summary"],
                                "section_type": "invalid_type",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Unknown section_type"):
        load_input_json(bad_type)


def test_evaluate_documents_rejects_invalid_bounds() -> None:
    """Invalid chunk parameters raise ValueError instead of looping or truncating silently."""
    docs = build_synthetic_fixtures()
    with pytest.raises(ValueError, match="docs must contain"):
        evaluate_documents(())
    with pytest.raises(ValueError, match="max_chars"):
        evaluate_documents(docs, max_chars=0)
    with pytest.raises(ValueError, match="overlap"):
        evaluate_documents(docs, max_chars=100, overlap=100)


def test_cli_outputs_and_error_exit_codes(tmp_path: Path) -> None:
    """CLI supports --json, --json-out, --markdown-out, and returns exit 2 on invalid input."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--json",
            "--seed",
            "965",
            "--max-chars",
            "3000",
            "--overlap",
            "400",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["schema_version"] == "ctiparsor-doc-structure-section-eval/1"
    assert payload["real_llm_executed"] is False
    assert payload["real_pdf_reader_executed"] is False
    assert json_out.is_file()
    assert md_out.is_file()
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload
    assert md_out.read_text(encoding="utf-8").startswith("# Document Structure")

    bad_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(tmp_path / "does_not_exist.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
    assert "error:" in bad_proc.stderr

    bad_overlap = subprocess.run(
        [sys.executable, str(CLI), "--max-chars", "200", "--overlap", "200"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_overlap.returncode == 2
