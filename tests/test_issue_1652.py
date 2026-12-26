"""#1652 — a .txt or .md file in UTF-16 is read as UTF-16, not as UTF-8 with replacements.

Notepad writes "Unicode" text as UTF-16 LE with a byte order mark.  The plain-text reader used
UTF-8 with errors="replace", so every NUL of the UTF-16 text reached the pipeline.  A BOM, and
UTF-16 without one (mostly ASCII text), now select the encoding; binary data does not pass as text.
"""
from __future__ import annotations

import codecs

import pytest

from pipeline.stage1_ingestion import ingest, ingestion_notes, ingestion_record

TEXT = "APT29 used SUNBURST. Résumé: 203.0.113.5 and evil.example.\nSecond line.\n"


def _write(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_utf8_text_is_read_unchanged(tmp_path):
    assert ingest(_write(tmp_path, "r.txt", TEXT.encode("utf-8"))) == TEXT


def test_utf8_byte_order_mark_is_not_kept_in_the_text(tmp_path):
    assert ingest(_write(tmp_path, "r.txt", codecs.BOM_UTF8 + TEXT.encode("utf-8"))) == TEXT


@pytest.mark.parametrize("bom, encoding", [
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
])
def test_utf16_with_a_byte_order_mark_is_decoded(tmp_path, bom, encoding):
    data = bom + TEXT.encode(encoding)

    assert ingest(_write(tmp_path, "r.txt", data)) == TEXT


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_without_a_byte_order_mark_is_decoded(tmp_path, encoding):
    ascii_text = "APT29 used SUNBURST. Second line, with 203.0.113.5 and evil.example.\n" * 4

    assert ingest(_write(tmp_path, "r.md", ascii_text.encode(encoding))) == ascii_text


@pytest.mark.parametrize(("data", "expected"), [
    ((TEXT.replace("é", "e") * 4 + "\0").encode("utf-16-le"), TEXT.replace("é", "e") * 4),      # NUL at the end
    (("page\x0c" + TEXT).encode("utf-16-le"), "page\x0c" + TEXT),                             # pdftotext page break
    (TEXT.encode("utf-16-le") + b"\x41", TEXT),                                               # cut in a character
    (codecs.BOM_UTF32_LE + TEXT.encode("utf-32-le"), TEXT),
    (codecs.BOM_UTF32_BE + TEXT.encode("utf-32-be"), TEXT),
])
def test_other_unicode_files_hold_no_nul(tmp_path, data, expected):
    assert ingest(_write(tmp_path, "r.txt", data)) == expected


def test_a_text_that_still_holds_nuls_is_noted(tmp_path):
    with ingestion_record():
        ingest(_write(tmp_path, "r.txt", b"APT29 used\x00 SUNBURST in the campaign.\n"))
        assert any("NUL characters" in note for note in ingestion_notes())


def test_binary_data_is_not_taken_for_utf16_text(tmp_path):
    # Zero bytes on every other position, as UTF-16 of ASCII would have, but the code units
    # are C1 control characters: this is not text, and it is read as the UTF-8 it was before.
    blob = b"\x00\x90" * 300

    result = ingest(_write(tmp_path, "blob.txt", blob))

    assert "\x90" not in result
    assert result == blob.decode("utf-8", errors="replace").replace("\r\n", "\n")


def test_utf16_with_invalid_units_is_noted(tmp_path):
    # A lone high surrogate: the bytes are not UTF-16, the replacement is recorded.
    data = codecs.BOM_UTF16_LE + "APT29".encode("utf-16-le") + b"\x00\xd8"

    with ingestion_record():
        result = ingest(_write(tmp_path, "bad.txt", data))
        notes = ingestion_notes()

    assert "APT29" in result
    assert any("utf-16-le" in note for note in notes), notes
