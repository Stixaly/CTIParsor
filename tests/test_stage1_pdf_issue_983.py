from pathlib import Path
from types import SimpleNamespace

import pytest

from pipeline import stage1_ingestion as s1
from tests.test_ingestion_structure import BLANK_SCAN, _make_pdf

HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.fixture(autouse=True)
def _fresh_ocr_language_caches(monkeypatch):
    """The Tesseract language caches are process-wide: this file's fake languages
    must not be left for the next test file (as tests/test_stage1_ocr_languages.py
    resets them)."""
    monkeypatch.setattr(s1, "_ocr_langs_in_use", {})
    monkeypatch.setattr(s1, "_installed_cache", {})


def _table_page():
    operators = [f"{x} 592 m {x} 720 l S" for x in (72, 210, 400, 540)]
    operators.extend(f"72 {y} m 540 {y} l S" for y in (720, 688, 632, 592))
    for y, row in (
        (704, ("Name", "SHA-256", "Description")),
        (671, ("sample.exe", HASH[:32], "First observed binary")),
        (651, ("", HASH[32:], "")),
        (612, ("second.exe", "none", "Unrelated control sample")),
    ):
        operators.extend(
            f"BT /F1 8 Tf {x} {y} Td ({value}) Tj ET"
            for x, value in zip((78, 216, 406), row, strict=True) if value
        )
    return "operators", "\n".join(operators)


@pytest.mark.parametrize("ocr_fails", [False, True])
def test_mixed_pdf_retains_standalone_table_and_ocr_order(tmp_path, monkeypatch, ocr_fails):
    standalone = _make_pdf(tmp_path / "table.pdf", [_table_page()])
    tail = ("text", "Last page of the report. " * 3)
    mixed = _make_pdf(tmp_path / "mixed.pdf", [_table_page(), BLANK_SCAN, tail])
    rasterized = []
    image = SimpleNamespace(close=lambda: None)

    def rasterize(path, *, dpi, first_page, last_page):
        assert path == str(mixed) and dpi == 300
        rasterized.append((first_page, last_page))
        if ocr_fails:
            raise RuntimeError("Poppler could not rasterize this page")
        return [image]

    # Keep real PDF parsing, page selection, text conversion and OCR routing.
    # Only the external rasterizer and OCR engine are test doubles.
    monkeypatch.setenv("OCR_LANG", "eng")
    monkeypatch.setattr(s1, "_OCR_AVAILABLE", True)
    monkeypatch.setattr(s1, "convert_from_path", rasterize, raising=False)
    monkeypatch.setattr(s1, "pytesseract", SimpleNamespace(
        get_languages=lambda config: ["eng"],
        image_to_string=lambda img, lang: "OCR read the scan",
    ), raising=False)
    expected_page = s1.ingest(str(standalone))
    if s1._MARKITDOWN_AVAILABLE:
        assert expected_page.startswith("| Name ")
    with s1.ocr_summary() as summary:
        text = s1.ingest(str(mixed))
    assert HASH in expected_page
    assert text.startswith(expected_page + "\n")
    assert text.endswith(s1.ingest(str(_make_pdf(tmp_path / "last.pdf", [tail]))))
    assert rasterized == [(2, 2)]
    if ocr_fails:
        assert "OCR read the scan" not in text and summary["pages_failed"] == 1
    else:
        assert text.splitlines()[-2] == "OCR read the scan" and not summary.get("pages_failed")


def test_distinct_notes_do_not_grow_with_the_pages_of_a_pdf(monkeypatch):
    class Page:
        def __init__(self, number):
            self.page_number = number

        def extract_text(self):
            return ""

    def boom(page):
        raise RuntimeError("markitdown failed")

    monkeypatch.setattr(s1, "_MARKITDOWN_AVAILABLE", True)
    monkeypatch.setattr(s1, "_markitdown_pdf_page", boom)
    with s1.ingestion_record():
        for number in range(1, 101):
            s1._read_pdf_text(Path("report.pdf"), Page(number))
        assert s1.ingestion_notes() == ["rich PDF text failed on a page: RuntimeError (repeated 100 times)"]
