"""#1683 — the HTML prescan reads its first 1024 bytes, not 1024 characters.

With a UTF-8 byte order mark, the prescan read `text[:1024]`: a character count, so a page of
multi-byte characters let the scan reach a `<meta charset>` beyond the first 1024 bytes, which a
browser would ignore.  The window is now those bytes, decoded in the encoding of the mark.
"""
from __future__ import annotations

import codecs

from pipeline.stage1_ingestion import _read_html_source, ingestion_notes, ingestion_record

MISMATCH = "declaration does not match byte order mark"


def _page(before_meta: str) -> bytes:
    html = f"<html><head>{before_meta}<meta charset=\"windows-1252\"></head><body>APT29</body></html>"
    return codecs.BOM_UTF8 + html.encode("utf-8")


def _notes_of(tmp_path, data: bytes) -> tuple[str, list[str]]:
    path = tmp_path / "page.html"
    path.write_bytes(data)
    with ingestion_record():
        text = _read_html_source(path)
        return text, ingestion_notes()


def test_a_declaration_within_the_first_1024_bytes_is_honoured(tmp_path):
    # Control: 600 ASCII characters, so the meta is inside the first 1024 bytes.
    _, notes = _notes_of(tmp_path, _page("x" * 600))

    assert any(MISMATCH in note for note in notes), notes


def test_a_declaration_after_1024_bytes_of_multibyte_text_is_not_read(tmp_path):
    # 600 Cyrillic characters are 1200 bytes: the meta is at byte 1212, past the window.
    text, notes = _notes_of(tmp_path, _page("ж" * 600))

    assert "APT29" in text
    assert not any(MISMATCH in note for note in notes), notes
