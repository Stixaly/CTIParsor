# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the offline input format qualification harness (#678)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.office_format_qualification import (
    DEFAULT_SEED,
    FORMAT_EML,
    FORMAT_XLSX,
    FORMATS,
    PARITY_NOT_EXECUTED,
    PARITY_UNSUPPORTED,
    PARITY_VERIFIED_STATIC,
    RUBRIC_WEIGHTS,
    SCHEMA_VERSION,
    GuardPolicy,
    LossRecord,
    _build_synthetic_png_bytes,
    _inspect_png,
    build_prioritization_rubric,
    inspect_stage1_limits,
    qualify_eml,
    qualify_image,
    qualify_pptx,
    qualify_xlsx,
    render_markdown_report,
    run_qualification_suite,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "qualify_office_formats.py"
HARNESS_FILE = ROOT / "evaluation" / "office_format_qualification.py"


def test_prioritization_rubric_weights_and_ranking() -> None:
    """Rubric weights sum to 1.0, ranks are unique 1..4, and XLSX leads."""
    assert sum(RUBRIC_WEIGHTS.values()) == pytest.approx(1.0)
    scores = build_prioritization_rubric()
    assert len(scores) == 4
    assert [s.rank for s in scores] == [1, 2, 3, 4]
    assert {s.format_name for s in scores} == set(FORMATS)
    assert scores[0].format_name == FORMAT_XLSX
    assert scores[0].recommended_first is True
    assert all(not s.recommended_first for s in scores[1:])
    assert scores[0].weighted_score >= scores[1].weighted_score >= scores[2].weighted_score >= scores[3].weighted_score

    suite = run_qualification_suite(format_name="all", seed=DEFAULT_SEED)
    assert suite.recommended_first_to_qualify == FORMAT_XLSX
    assert suite.recommended_next_new_format == FORMAT_EML


def test_suite_determinism_and_flags() -> None:
    """Suite reports are deterministic for identical seeds and never execute the live pipeline."""
    first = run_qualification_suite(format_name="all", seed=678)
    second = run_qualification_suite(format_name="all", seed=678)
    assert first.schema_version == SCHEMA_VERSION
    assert first.real_pipeline_executed is False
    assert first.overall_ok is True

    d1 = first.to_dict()
    d2 = second.to_dict()
    # Ignore elapsed_ms timing jitter when verifying structural determinism.
    for report in (d1["reports"], d2["reports"]):
        for item in report:
            for hostile in item["hostile_checks"]:
                hostile["elapsed_ms"] = 0.0
    assert d1 == d2


def test_xlsx_qualification_fidelity_and_hostile_guards() -> None:
    """XLSX checks reading order, empty/merged cells, external formula exclusion, and hostile blocks."""
    report = qualify_xlsx(seed=678)
    assert report.all_fidelity_ok is True
    assert report.all_hostile_blocked is True

    fidelity_by_id = {c.check_id: c for c in report.fidelity_checks}
    assert fidelity_by_id["xlsx_external_formula_excluded"].ok is True
    assert fidelity_by_id["xlsx_merged_cell_detected"].ok is True
    assert fidelity_by_id["xlsx_empty_cell_handling"].ok is True

    hostile_by_id = {h.case_id: h for h in report.hostile_checks}
    assert hostile_by_id["xlsx_zip_bomb"].reason == "zip_bomb_ratio_exceeded"
    assert hostile_by_id["xlsx_path_traversal"].reason == "path_traversal_entry"
    assert hostile_by_id["xlsx_vba_macro"].reason == "vba_macro_refused"
    assert hostile_by_id["xlsx_xxe_doctype"].reason == "xml_external_entity_blocked"
    assert hostile_by_id["xlsx_nested_archive"].reason == "nested_archive_refused"
    assert hostile_by_id["xlsx_corrupt_header"].reason == "corrupt_zip_archive"
    assert hostile_by_id["xlsx_timeout_budget"].reason == "timeout_budget_exceeded"

    assert any("cached-evil-value" not in line for line in report.extracted_preview)
    assert all("cached-evil-value" not in line for line in report.extracted_preview)


def test_pptx_qualification_fidelity_and_hostile_guards() -> None:
    """PPTX checks slide/table/notes ordering, image loss accounting, and hostile blocks."""
    report = qualify_pptx(seed=678)
    assert report.all_fidelity_ok is True
    assert report.all_hostile_blocked is True

    hostile_by_id = {h.case_id: h for h in report.hostile_checks}
    assert hostile_by_id["pptx_zip_bomb"].reason == "zip_bomb_ratio_exceeded"
    assert hostile_by_id["pptx_path_traversal"].reason == "path_traversal_entry"
    assert hostile_by_id["pptx_vba_macro"].reason == "vba_macro_refused"
    assert hostile_by_id["pptx_xxe_doctype"].reason == "xml_external_entity_blocked"
    assert hostile_by_id["pptx_nested_archive"].reason == "nested_archive_refused"
    assert hostile_by_id["pptx_too_many_entries"].reason == "too_many_entries"
    assert hostile_by_id["pptx_corrupt_header"].reason == "corrupt_zip_archive"
    assert hostile_by_id["pptx_timeout_budget"].reason == "timeout_budget_exceeded"
    assert any(loss.loss_category == "slide_embedded_image_unparsed" for loss in report.losses)


def test_eml_qualification_non_recursive_and_hostile_guards() -> None:
    """EML preserves headers/body, skips nested email body, and blocks hostile attachments."""
    report = qualify_eml(seed=678)
    assert report.all_fidelity_ok is True
    assert report.all_hostile_blocked is True

    assert all("NESTED_SECRET_BODY_MUST_NOT_BE_PARSED" not in line for line in report.extracted_preview)
    hostile_by_id = {h.case_id: h for h in report.hostile_checks}
    assert hostile_by_id["eml_recursive_nested_email"].blocked is True
    assert hostile_by_id["eml_path_traversal_attachment"].reason == "attachment_path_traversal"
    assert hostile_by_id["eml_dangerous_attachment"].reason == "dangerous_attachment_refused"
    assert hostile_by_id["eml_too_many_attachments"].reason == "too_many_attachments"
    assert hostile_by_id["eml_corrupt_header"].reason == "corrupt_email_headers"
    assert hostile_by_id["eml_timeout_budget"].reason == "timeout_budget_exceeded"


def test_image_qualification_and_pixel_cap_guard() -> None:
    """Image checks PNG header/dimensions, explicit OCR loss, and pixel-bomb rejection."""
    report = qualify_image(seed=678)
    assert report.all_fidelity_ok is True
    assert report.all_hostile_blocked is True

    hostile_by_id = {h.case_id: h for h in report.hostile_checks}
    assert hostile_by_id["image_pixel_bomb"].reason == "image_dimension_cap_exceeded"
    assert hostile_by_id["image_bad_magic"].reason == "corrupt_image_signature"
    assert hostile_by_id["image_truncated"].reason == "truncated_image_stream"
    assert hostile_by_id["image_bad_crc"].reason == "invalid_chunk_crc32"
    assert hostile_by_id["image_oversized_declared"].reason == "image_size_cap_exceeded"
    assert hostile_by_id["image_timeout_budget"].reason == "timeout_budget_exceeded"

    # Also verify pixel-count cap triggers when width and height individually fit.
    pixel_only_bomb = _build_synthetic_png_bytes(8_000, 8_000)
    ok, reason, _ = _inspect_png(pixel_only_bomb, GuardPolicy())
    assert ok is False
    assert reason == "image_pixel_bomb_blocked"


def test_stage1_ast_snapshot_matches_live_repo(tmp_path: Path) -> None:
    """Read-only AST inspection matches live Stage 1 constants and handles missing files."""
    snapshot = inspect_stage1_limits()
    assert snapshot.inspected is True
    assert snapshot.mismatches == ()
    assert snapshot.constants["_MAX_INPUT_BYTES"] == 50 * 1024 * 1024
    assert snapshot.constants["_MAX_DOCX_UNCOMPRESSED_BYTES"] == 512 * 1024 * 1024

    missing = inspect_stage1_limits(tmp_path / "missing_stage1.py")
    assert missing.inspected is False
    assert missing.constants == {}


def test_parity_losses_and_dependency_matrices() -> None:
    """Reports separate static parity vs not_executed and populate structured losses."""
    suite = run_qualification_suite(format_name="all")
    by_name = {r.format_name: r for r in suite.reports}

    xlsx_parity = {p.surface: p.status for p in by_name[FORMAT_XLSX].parity_matrix}
    assert xlsx_parity["cli"] == PARITY_VERIFIED_STATIC
    assert xlsx_parity["api"] == PARITY_VERIFIED_STATIC
    assert xlsx_parity["ui"] == PARITY_VERIFIED_STATIC
    assert xlsx_parity["runtime_e2e_pipeline"] == PARITY_NOT_EXECUTED

    eml_parity = {p.surface: p.status for p in by_name[FORMAT_EML].parity_matrix}
    assert eml_parity["cli"] == PARITY_UNSUPPORTED
    assert eml_parity["runtime_e2e_pipeline"] == PARITY_NOT_EXECUTED

    for report in suite.reports:
        assert len(report.dependencies) >= 1
        assert len(report.losses) >= 1
        for loss in report.losses:
            payload = loss.to_dict()
            assert {"loss_category", "severity", "count", "mitigation"}.issubset(payload)


def test_no_top_level_error_classes_in_harness() -> None:
    """Harness module defines no top-level *Error or *Exception classes."""
    tree = ast.parse(HARNESS_FILE.read_text(encoding="utf-8"), filename=str(HARNESS_FILE))
    bad = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert bad == []


def test_validation_rejects_invalid_inputs() -> None:
    """Invalid formats, negative seeds, invalid policies, and bad loss records fail loudly."""
    with pytest.raises(ValueError, match="Unknown format"):
        run_qualification_suite(format_name="rtf")
    with pytest.raises(ValueError, match="seed"):
        run_qualification_suite(seed=-1)
    with pytest.raises(ValueError, match="max_decompression_ratio"):
        GuardPolicy(max_decompression_ratio=0.0)
    with pytest.raises(ValueError, match="max_entries"):
        GuardPolicy(max_entries=0)
    with pytest.raises(ValueError, match="Unknown severity"):
        LossRecord("cat", "extreme", 1, "fix")


def test_markdown_renderer_contains_key_sections() -> None:
    """Rendered Markdown includes prioritization, parity, dependencies, and losses."""
    result = run_qualification_suite(format_name="all")
    md = render_markdown_report(result)
    assert md.startswith("# Office and Input Format Qualification Report (#678)")
    assert "## Prioritization rubric" in md
    assert "## CLI / API / UI parity matrix" in md
    assert "## Offline dependency matrix" in md
    assert "## Structured losses" in md


def test_cli_outputs_and_exit_codes(tmp_path: Path) -> None:
    """CLI supports --format, --seed, --json, --json-out, --markdown-out, and exit code 2."""
    json_out = tmp_path / "qual.json"
    md_out = tmp_path / "qual.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--format",
            "xlsx",
            "--seed",
            "42",
            "--json",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["seed"] == 42
    assert [r["format_name"] for r in payload["reports"]] == ["xlsx"]
    assert payload["overall_ok"] is True
    assert json_out.exists()
    assert md_out.exists()
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload

    bad_format = subprocess.run(
        [sys.executable, str(CLI), "--format", "invalid"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert bad_format.returncode == 2

    bad_seed = subprocess.run(
        [sys.executable, str(CLI), "--seed", "-5"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert bad_seed.returncode == 2
