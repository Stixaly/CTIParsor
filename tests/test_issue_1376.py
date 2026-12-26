"""#1376 — bare filenames in any script, whole names with spaces, and no fragment of one."""
from __future__ import annotations

import re

import pytest

import pipeline.stage2_extraction as s2
from models.schemas import EntityType


def _files(text: str) -> list[str]:
    return sorted(e.value for e in s2._extract_bare_filenames(text) if e.entity_type == EntityType.FILE)


@pytest.mark.parametrize(("text", "found"), [
    ("The archive Матеріали_конференції_pdf.exe was sent", ["Матеріали_конференції_pdf.exe"]),
    ("the name планирование.zip (tran", ["планирование.zip"]),
    ('sites called "архив с фото.rar" (photo', ["архив с фото.rar"]),
    ("topics (пріоритетні теми співпраці.exe) and", ["пріоритетні теми співпраці.exe"]),
    ("the lure “K-Lite Codec Pack.exe” was", ["K-Lite Codec Pack.exe"]),
    ("the lure `K-Lite Codec Pack.exe` was", ["K-Lite Codec Pack.exe"]),
    ("| **File Name** | Course 5 – 16 October 2020.exe |", ["Course 5 – 16 October 2020.exe"]),
])
def test_a_whole_name_is_kept(text, found):
    assert _files(text) == found


@pytest.mark.parametrize("text", [
    "The archive Форма заявки.zip was sent",
    "document named матеріали конференції з\nкіберзахисту_pdf.exe",
    "The file K-Lite Codec Pack.exe was sent",
    "such as Discord Server Tool.exe and",
])
def test_a_fragment_is_refused_with_its_reason(text):
    s2.extract_entities(text)
    assert s2.discarded_counts().get("partial_filename") == 1
    assert _files(text) == []


@pytest.mark.parametrize(("text", "found"), [
    ("run the file update.exe", ["update.exe"]),
    ("The Setup.exe file", ["Setup.exe"]),                           # first word of the line
    ("It ran. Legitimate AutoIt3.exe is used", ["AutoIt3.exe"]),     # first word of the sentence
    ('description = "Detects SHARPCOFFE.VBS"', ["SHARPCOFFE.VBS"]),  # first word of the quote
    ("resembles the Winnti Dropper Install.exe here", ["Install.exe"]),
    ("the MD5 Invoice.exe", ["Invoice.exe"]),
    ("File Name\nInvoice.exe", ["Invoice.exe"]),
])
def test_a_name_after_another_word_is_kept(text, found):
    assert _files(text) == found


@pytest.mark.parametrize(("text", "found"), [
    ('it types "run the file update.exe" then', ["update.exe"]),
    ('it types "wscript doc.vbs" then', ["doc.vbs"]),
    ('the pair "loader.dll and update.exe" is', ["loader.dll", "update.exe"]),
    ("it was dropped (as seen in update.exe) then", ["update.exe"]),
    ("| Payload | It then drops update.exe |", ["update.exe"]),
])
def test_a_command_or_a_sentence_is_no_filename(text, found):
    assert _files(text) == found


@pytest.mark.parametrize("text", [
    'called "архив с фото.rar" (photo', "(пріоритетні теми співпраці.exe)", "`K-Lite Codec Pack.exe`",
    "| File Name | Course 5 – 16 October 2020.exe |", "“a b.exe”", '"no file here"',
])
def test_re2_and_re_read_a_bounded_name_alike(text):
    re2 = pytest.importorskip("re2")
    compiled = s2._BOUNDED_FILENAME_PATTERN
    source = compiled.pattern.removeprefix("(?i)")
    ours = [m.group(2) for m in re.compile(source, re.IGNORECASE).finditer(text)]
    assert [m.group(2) for m in re2.compile("(?i)" + source).finditer(text)] == ours
    assert [m.group(2) for m in compiled.finditer(text)] == ours


@pytest.mark.parametrize("text", ['"' * 60_000, '"a ' * 30_000, "(" + "я " * 60_000, "Aa " * 40_000 + "B.exe"])
def test_a_hostile_text_stays_linear(text):
    import time
    t0 = time.perf_counter()
    s2._extract_bare_filenames(text)
    assert time.perf_counter() - t0 < 2


_TABLE = """| SHA-256 | File name | Note |
|---|---|---|
| aa | Форма заявки.zip | opened |
| bb | **K-Lite Codec Pack.exe** | the archive Setup Tool.exe |
| cc | run the file update.exe | a command |
| dd | plain.exe | x |

| Value | Comment |
|---|---|
| ee | Other Tool Pack.exe |
"""


def test_a_name_with_spaces_is_read_under_a_file_name_heading():
    files = [e.value for e in s2._extract_bare_filenames(_TABLE)]
    assert {"Форма заявки.zip", "K-Lite Codec Pack.exe", "update.exe", "plain.exe"} <= set(files)
    # Neither a command, nor another column, nor another table.
    assert not {f for f in files if " " in f} - {"Форма заявки.zip", "K-Lite Codec Pack.exe"}


def test_the_heading_is_that_of_the_table_and_the_reading_is_linear():
    assert [v for _, v in s2._names_under_a_heading("| File name |\n\n| Codec Pack.exe |\n")] == []
    text = "| File name |\n|---|\n" + "| Codec Pack.exe |\r\n" * 20_000
    names = list(s2._names_under_a_heading(text))
    assert len(names) == 20_000 and all(text[at:at + len(n)] == n for at, n in names[:50])


def test_a_cell_that_lists_several_files_gives_each_one():
    text = "| File name | Note |\n|---|---|\n| Setup Tool.exe, Other Tool.exe; Setup Tool.exe | x |\n"
    assert [text[at:at + len(v)] for at, v in s2._names_under_a_heading(text)] == [
        "Setup Tool.exe", "Other Tool.exe", "Setup Tool.exe"]
    assert [e.value for e in s2._extract_bare_filenames(text)] == ["Setup Tool.exe", "Other Tool.exe"]
    # On a row, where the cell is not split, two files are never one name.
    assert not [e.value for e in s2._extract_bare_filenames("| File name | Setup Tool.exe, Other Tool.exe |")
                if "," in e.value]
