"""#1867 — a .txt or .md file without a byte order mark that is not UTF-8 is read as
Windows-1252 and noted, not read as UTF-8 with replacements (which lost the accents
silently).  The rule is the HTML one (#983): a file that is not valid UTF-8 but holds
a valid multi-byte sequence is damaged UTF-8, with its invalid bytes replaced and
noted; anything else is Windows-1252, noted.
"""
from __future__ import annotations

import codecs

import pytest

from pipeline.orchestrator import DEGRADED, Document, RunOptions, run_document
from pipeline.stage1_ingestion import ingest, ingestion_notes, ingestion_record

CP1252_TEXT = "Résumé « APT29 » : “évil.example” et 203.0.113.5 — l’acteur.\nSecond line.\n"
UTF8_TEXT = "Résumé « APT29 » : « évil.example » et 203.0.113.5 — l’acteur.\nSecond line.\n"
ASCII_TEXT = "APT29 used SUNBURST. Second line, with 203.0.113.5 and evil.example.\n"


def _write(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def _read_with_notes(path: str) -> tuple[str, list[str]]:
    with ingestion_record():
        text = ingest(path)
        return text, ingestion_notes()


@pytest.mark.parametrize("name", ["r.txt", "r.md"])
def test_windows_1252_text_is_read_as_windows_1252_and_noted(tmp_path, name):
    text, notes = _read_with_notes(_write(tmp_path, name, CP1252_TEXT.encode("cp1252")))

    assert text == CP1252_TEXT
    assert notes == ["text encoding: fell back to Windows-1252"]


def test_valid_utf8_with_accents_has_no_note(tmp_path):
    text, notes = _read_with_notes(_write(tmp_path, "r.txt", UTF8_TEXT.encode("utf-8")))

    assert text == UTF8_TEXT
    assert notes == []


def test_plain_ascii_has_no_note(tmp_path):
    text, notes = _read_with_notes(_write(tmp_path, "r.md", ASCII_TEXT.encode("ascii")))

    assert text == ASCII_TEXT
    assert notes == []


def test_mostly_utf8_with_one_bad_byte_keeps_utf8_and_notes_the_damage(tmp_path):
    before = "Résumé : é è à ü ö ï ç, é è à ü ö ï ç, é è à ü ö ï ç. "
    after = "Fin : é è à ü ö ï ç.\n"
    data = before.encode("utf-8") + b"\xff" + after.encode("utf-8")

    text, notes = _read_with_notes(_write(tmp_path, "r.txt", data))

    assert text == before + "\ufffd" + after
    assert notes == ["text encoding: UTF-8 bytes damaged: invalid bytes replaced"]


def test_windows_1252_undefined_byte_is_noted_and_does_not_raise(tmp_path):
    data = b"APT29 used \x81 in the campaign, 203.0.113.5.\n"

    text, notes = _read_with_notes(_write(tmp_path, "r.txt", data))

    assert text == "APT29 used \ufffd in the campaign, 203.0.113.5.\n"
    assert notes == ["text encoding: fell back to Windows-1252; undefined bytes replaced"]


def test_utf8_byte_order_mark_with_accents_is_unchanged_and_has_no_note(tmp_path):
    text, notes = _read_with_notes(_write(tmp_path, "r.txt", codecs.BOM_UTF8 + UTF8_TEXT.encode("utf-8")))

    assert text == UTF8_TEXT
    assert notes == []


def test_utf8_byte_order_mark_over_windows_1252_is_read_as_windows_1252(tmp_path):
    text, notes = _read_with_notes(_write(tmp_path, "r.txt", codecs.BOM_UTF8 + CP1252_TEXT.encode("cp1252")))

    assert text == CP1252_TEXT
    assert notes == ["text encoding: fell back to Windows-1252"]


@pytest.mark.parametrize("bom, encoding", [
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
])
def test_utf16_with_a_byte_order_mark_with_accents_is_unchanged_and_has_no_note(tmp_path, bom, encoding):
    text, notes = _read_with_notes(_write(tmp_path, "r.txt", bom + CP1252_TEXT.encode(encoding)))

    assert text == CP1252_TEXT
    assert notes == []


def test_windows_1252_report_degrades_stage_1(tmp_path, monkeypatch, mock_llm):
    report = _write(tmp_path, "report.txt", CP1252_TEXT.encode("cp1252"))
    opts = RunOptions(consensus=False, document_relations=False, llm_parallelism=1,
                      disabled=frozenset({"2f"}), verify_relationships=False, verify_ttps=False)
    monkeypatch.setattr("pipeline.stage2c_ttp_semantic._SKIP_HEAVY", True)
    monkeypatch.setattr("pipeline.stage2d_cyner._SKIP_HEAVY", True)
    monkeypatch.setattr("pipeline.stage2e_gliner._SKIP_HEAVY", True)

    result = run_document(Document(file_path=report), opts)

    stage1 = result.outcome("1")
    assert stage1.status == DEGRADED
    assert stage1.reason == "text encoding: fell back to Windows-1252"
