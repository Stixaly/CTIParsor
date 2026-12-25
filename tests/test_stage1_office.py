"""Stage 1 office formats (#1025, ADR-0113): PPTX slides + speaker notes, XLSX
`Feuille!Cellule = valeur` lines, CSV rows — and the zip guards every OOXML
container (.pptx/.xlsx) gets before its parser runs.

A corrupt file, a zip bomb, a nested archive or a VBA macro is a ValueError
from ingest(), never another exception (#609's rule, extended to the new
formats); the CLI batch survives it.
"""
from __future__ import annotations

import datetime
import struct
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import openpyxl
import pytest
from pptx import Presentation
from pptx.util import Inches

import main
from api.routes import upload as upload_route
from models.schemas import EntityType
from pipeline import stage1_ingestion as s1
from pipeline.stage1_ingestion import extract_reference_date, ingest
from pipeline.stage2_extraction import extract_entities, refang

IOC = "185.220.101.45"
DOMAIN = "evil.example.com"
HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


# ── Fixtures: real office files, built with the parsers' own libraries ───────

def _make_pptx(path: Path, *, notes: bool = True, table: bool = False) -> Path:
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[1])          # Title and Content
    slide.shapes.title.text = "APT1 report"
    slide.placeholders[1].text = f"C2 used {IOC} and {DOMAIN.replace('.', '[.]')} ."
    if notes:
        slide.notes_slide.notes_text_frame.text = f"Presenter note: {HASH}"
    if table:
        second = prs.slides.add_slide(prs.slide_layouts[5])     # Title Only
        second.shapes.title.text = "IOC table"
        tbl = second.shapes.add_table(2, 2, Inches(1), Inches(2), Inches(6), Inches(1)).table
        tbl.cell(0, 0).text = "Type"
        tbl.cell(0, 1).text = "Value"
        tbl.cell(1, 0).text = "sha256"
        tbl.cell(1, 1).text = HASH
    prs.save(str(path))
    return path


def _make_xlsx(path: Path, *, formula: bool = True) -> Path:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "IOC"
    ws["A1"] = "Type"
    ws["B1"] = "Valeur"
    ws["A2"] = "ip"
    ws["B2"] = IOC
    ws["A3"] = "sha256"
    ws["B3"] = HASH
    if formula:
        ws["A4"] = "formula"
        ws["B4"] = "=1+1"                       # never evaluated: no cached value
    ws["A5"] = "date"
    ws["B5"] = datetime.datetime(2026, 12, 5, 10, 30)
    notes = wb.create_sheet("Notes")
    notes["A1"] = "multi\nline cell"
    wb.save(str(path))
    return path


def _ioc_entities(text: str) -> set[tuple[str, str]]:
    """The (type, value) IoC entities Stage 2 reads out of an ingested text."""
    return {(e.entity_type.value, e.value) for e in extract_entities(refang(text))
            if e.entity_type in (EntityType.IPV4, EntityType.DOMAIN, EntityType.SHA256)}


# ── PPTX ─────────────────────────────────────────────────────────────────────

def test_pptx_is_one_block_per_slide_with_its_title_and_notes(tmp_path):
    path = _make_pptx(tmp_path / "report.pptx")
    text = ingest(str(path))

    assert "[Diapositive 1 : APT1 report]" in text
    assert f"C2 used {IOC}" in text
    assert "[Notes de la diapositive 1]" in text and HASH in text
    # The title shape is the block's header, not repeated in its body.
    assert text.count("APT1 report") == 1


def test_pptx_slide_without_title_gets_a_plain_header(tmp_path):
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])          # Blank
    box = slide.shapes.add_textbox(Inches(1), Inches(1), Inches(6), Inches(1))
    box.text_frame.text = f"Body only, with {IOC}."
    path = tmp_path / "blank.pptx"
    prs.save(str(path))

    text = ingest(str(path))

    assert "[Diapositive 1]" in text and f"with {IOC}." in text


def test_pptx_tables_are_read_row_by_row(tmp_path):
    path = _make_pptx(tmp_path / "table.pptx", table=True)
    text = ingest(str(path))

    assert "[Diapositive 2 : IOC table]" in text
    assert "Type | Value" in text
    assert f"sha256 | {HASH}" in text


def test_pptx_iocs_reach_stage_2(tmp_path):
    path = _make_pptx(tmp_path / "report.pptx")
    found = _ioc_entities(ingest(str(path)))

    assert ("ipv4", IOC) in found
    assert ("domain", DOMAIN) in found          # refanged from evil[.]example[.]com
    assert ("sha256", HASH) in found            # from the speaker notes


def test_pptx_reference_date_comes_from_core_properties(tmp_path):
    prs = Presentation()
    prs.slides.add_slide(prs.slide_layouts[6])
    prs.core_properties.created = datetime.datetime(2023, 3, 15, tzinfo=datetime.timezone.utc)
    path = tmp_path / "r.pptx"
    prs.save(str(path))

    assert extract_reference_date(str(path)) == datetime.datetime(2023, 3, 15, tzinfo=datetime.timezone.utc)


# ── XLSX ─────────────────────────────────────────────────────────────────────

def test_xlsx_cells_are_sheet_cell_lines(tmp_path):
    path = _make_xlsx(tmp_path / "ioc.xlsx")
    text = ingest(str(path))
    lines = text.splitlines()

    assert f"IOC!B2 = {IOC}" in lines
    assert f"IOC!B3 = {HASH}" in lines
    assert "IOC!B5 = 2026-12-05T10:30:00" in lines          # a date as ISO
    assert "Notes!A1 = multi line cell" in lines            # one line per cell



def test_xlsx_formula_is_never_evaluated(tmp_path):
    path = _make_xlsx(tmp_path / "formula.xlsx", formula=True)
    text = ingest(str(path))

    # data_only=True: the formula has no cached value, so the cell is
    # quarantined (absent), not calculated — "=1+1" never becomes "2".
    assert "=1+1" not in text and "IOC!B4" not in text
    assert "IOC!A4 = formula" in text


def test_xlsx_iocs_reach_stage_2_and_cite_their_cell(tmp_path):
    path = _make_xlsx(tmp_path / "ioc.xlsx")
    text = ingest(str(path))
    found = _ioc_entities(text)

    assert ("ipv4", IOC) in found and ("sha256", HASH) in found
    # The evidence span of an entity is its match in this text: the line it
    # lands on names the cell it came from.
    for value in (IOC, HASH):
        line = next(ln for ln in text.splitlines() if value in ln)
        assert line.startswith("IOC!")


def test_xlsx_reference_date_comes_from_core_properties(tmp_path):
    wb = openpyxl.Workbook()
    wb.active["A1"] = "x"
    wb.properties.created = datetime.datetime(2024, 1, 2, tzinfo=datetime.timezone.utc)
    path = tmp_path / "r.xlsx"
    wb.save(str(path))

    assert extract_reference_date(str(path)) == datetime.datetime(2024, 1, 2, tzinfo=datetime.timezone.utc)


# ── CSV ──────────────────────────────────────────────────────────────────────

def test_csv_rows_are_numbered_lines_and_quoted_fields_stay_whole(tmp_path):
    path = tmp_path / "ioc.csv"
    path.write_text('type;valeur\nip;185.220.101.45\nnote;"quoted, with comma"\n',
                    encoding="utf-8")

    text = ingest(str(path))

    assert text.splitlines() == ["L1 : type | valeur", f"L2 : ip | {IOC}",
                                 "L3 : note | quoted, with comma"]
    assert ("ipv4", IOC) in _ioc_entities(text)


def test_csv_comma_dialect_and_bom(tmp_path):
    path = tmp_path / "ioc.csv"
    path.write_bytes(f"a,b\n{DOMAIN},{HASH}\n".encode("utf-8-sig"))

    text = ingest(str(path))

    assert text.splitlines() == ["L1 : a | b", f"L2 : {DOMAIN} | {HASH}"]
    found = _ioc_entities(text)
    assert ("domain", DOMAIN) in found and ("sha256", HASH) in found


def test_csv_unbalanced_quote_does_not_crash(tmp_path):
    path = tmp_path / "weird.csv"
    path.write_text('a,b\n"unbalanced\n', encoding="utf-8")
    assert ingest(str(path)).splitlines() == ["L1 : a | b", "L2 : unbalanced"]


# ── Zip guards on every OOXML container (#1025) ──────────────────────────────

def _zip_with(path: Path, members: dict[str, bytes], compress: int = zipfile.ZIP_STORED) -> Path:
    with zipfile.ZipFile(path, "w", compress) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def test_a_corrupt_pptx_or_xlsx_is_a_value_error(tmp_path):
    for name in ("corrupt.pptx", "corrupt.xlsx"):
        path = tmp_path / name
        path.write_bytes(b"PK\x03\x04garbage-not-a-zip")
        with pytest.raises(ValueError, match=rf"^{name}: unreadable or corrupt (pptx|xlsx) file \("):
            ingest(str(path))


def test_a_zip_bomb_is_refused_on_its_declared_sizes(tmp_path, monkeypatch):
    path = _zip_with(tmp_path / "bomb.xlsx",
                     {"xl/worksheets/sheet1.xml": b"<x/>" * 512})   # 2048 declared bytes
    monkeypatch.setattr(s1, "_MAX_DOCX_UNCOMPRESSED_BYTES", 1024)
    with pytest.raises(ValueError, match="trop volumineux"):
        s1._read_xlsx(path)
    with pytest.raises(ValueError, match="trop volumineux"):
        s1._ooxml_created_date(path)


def test_a_nested_archive_member_is_refused(tmp_path):
    inner = tmp_path / "inner.zip"
    _zip_with(inner, {"x": b"y"})
    path = _zip_with(tmp_path / "nested.xlsx",
                     {"[Content_Types].xml": b"<Types/>", "evil.zip": inner.read_bytes()})
    with pytest.raises(ValueError, match=r"archive imbriquée refus.") as excinfo:
        ingest(str(path))
    # The member's name is read from the document: it must not leak into the
    # job's error field or the Stage 1 report (#1118).
    assert "evil.zip" not in str(excinfo.value)


def test_a_vba_macro_member_is_refused(tmp_path):
    path = _zip_with(tmp_path / "macro.pptx",
                     {"[Content_Types].xml": b"<Types/>", "ppt/vbaProject.bin": b"\x00" * 32})
    with pytest.raises(ValueError, match="Macro VBA refusée"):
        ingest(str(path))


def test_too_many_zip_entries_is_refused(tmp_path, monkeypatch):
    path = _zip_with(tmp_path / "many.xlsx", {f"xl/worksheets/s{i}.xml": b"<x/>" for i in range(4)})
    monkeypatch.setattr(s1, "_MAX_OOXML_ENTRIES", 3)
    # Refused by counting the central-directory headers by signature, before the
    # zip is even opened (infolist patched to fail if called).
    def _forbidden(self):
        raise AssertionError("infolist() called despite the pre-check")
    monkeypatch.setattr(zipfile.ZipFile, "infolist", _forbidden)
    with pytest.raises(ValueError, match="Trop d'entrées dans l'archive"):
        s1._check_ooxml_size(path)


def test_a_big_archive_with_few_entries_is_not_refused(tmp_path):
    # Regression (security review #1025): size // 46 is an UPPER bound on the
    # entry count — a 3 MB archive with 2 members must pass the count check.
    path = _zip_with(tmp_path / "big.xlsx",
                     {"[Content_Types].xml": b"<Types/>",
                      "xl/worksheets/sheet1.xml": b"x" * (3 * 1024 * 1024)})
    assert path.stat().st_size // 46 > s1._MAX_OOXML_ENTRIES
    s1._check_ooxml_size(path)          # no ValueError


# ── Dispatch ─────────────────────────────────────────────────────────────────

def test_the_unsupported_format_message_lists_the_office_formats(tmp_path):
    f = tmp_path / "test.xyz"
    f.write_text("hello")
    with pytest.raises(ValueError, match=r"Formats acceptés : pdf, docx, pptx, xlsx, csv, html"):
        ingest(str(f))


def test_cli_and_upload_allowlists_agree():
    assert main.SUPPORTED_EXTENSIONS == upload_route.SUPPORTED
    assert set(upload_route.SUPPORTED_MIME) == upload_route.SUPPORTED
    for ext in (".pptx", ".xlsx", ".csv"):
        assert ext in main.SUPPORTED_EXTENSIONS and ext in upload_route.SUPPORTED_MIME


# ── CLI batch over office files ──────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _no_database_no_local_settings(monkeypatch):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", None)
    for var in ("PIPELINE_DISABLED_STAGES", "STIX_TLP", "TTP_MODE"):
        monkeypatch.delenv(var, raising=False)


def test_a_cli_batch_reads_pptx_xlsx_and_csv_and_survives_a_corrupt_one(
        monkeypatch, tmp_path, capsys):
    reports = tmp_path / "in"
    reports.mkdir()
    _make_pptx(reports / "slides.pptx")
    _make_xlsx(reports / "table.xlsx")
    (reports / "iocs.csv").write_text(f"type,value\nip,{IOC}\n", encoding="utf-8")
    (reports / "broken.xlsx").write_bytes(b"PK\x03\x04garbage")

    seen: dict[str, set[tuple[str, str]]] = {}

    def run_document(document, options, hooks):
        text = ingest(document.file_path)
        seen[Path(document.file_path).name] = _ioc_entities(text)
        return SimpleNamespace(entities=[], llm_result=None, ran=lambda stage: False, ioc_coverage=None,
                               bundle=None, stages=[], valid=True, validation="validated")

    monkeypatch.setattr(main, "run_document", run_document)
    monkeypatch.setattr("sys.argv",
                        ["main.py", "--no-llm", "--input-dir", str(reports), "--output-dir", str(tmp_path / "out")])
    try:
        main.main()
    except SystemExit as exc:
        code = 0 if exc.code is None else exc.code
    else:
        code = 0
    out = capsys.readouterr().out

    assert code == 1                                  # broken.xlsx failed, the batch went on
    assert ("ipv4", IOC) in seen["slides.pptx"]
    assert ("sha256", HASH) in seen["table.xlsx"]
    assert ("ipv4", IOC) in seen["iocs.csv"]
    assert "broken.xlsx: unreadable or corrupt xlsx file" in out
    assert "Traceback" not in out
    assert "✔  slides.pptx" in out and "✔  table.xlsx" in out and "✔  iocs.csv" in out
    assert "✖  broken.xlsx" in out


# ── Review fixes: bounded zip inflation, entry pre-check, exact VBA paths,
# per-field CSV cap, input size cap, group depth ─────────────────────────────

def _lying_zip(path: Path, member: str = "xl/worksheets/sheet1.xml",
               declared: int = 100, real_bytes: int = 50 * 1024 * 1024) -> Path:
    """A zip whose headers declare `declared` uncompressed bytes while the
    deflate stream really inflates to `real_bytes` (CRC of the first `declared`
    bytes, so the read itself succeeds): a read must return only the declared
    bytes, in blocks of at most _MAX_ZIP_READ_BLOCK — never the 2 GB transient
    of an unpatched ZipExtFile.MAX_N."""
    real = bytes(real_bytes)
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    stream = comp.compress(real) + comp.flush()
    crc = zlib.crc32(real[:declared])
    name = member.encode()
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc,
                        len(stream), declared, len(name), 0) + name + stream
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0, crc,
                          len(stream), declared, len(name), 0, 0, 0, 0, 0, 0) + name
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
    path.write_bytes(local + central + eocd)
    return path


def test_the_zip_read_block_is_bounded_to_1_mb():
    # CPython 3.14's ZipExtFile.MAX_N is (1<<31)-1; bounded at the module's import.
    assert s1.zipfile.ZipExtFile.MAX_N == 1 << 20


def test_a_lying_zip_header_returns_only_the_declared_bytes(tmp_path):
    path = _lying_zip(tmp_path / "lying.xlsx")
    s1._check_ooxml_size(path)                       # the DECLARED sum is tiny: passes
    with zipfile.ZipFile(path) as zf:
        data = zf.read("xl/worksheets/sheet1.xml")
    assert len(data) == 100                          # truncated to the declared size
    with pytest.raises(ValueError, match="unreadable or corrupt xlsx"):
        ingest(str(path))                            # the parser fails cleanly on it


def test_the_entry_count_precheck_counts_the_central_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(s1, "_MAX_OOXML_ENTRIES", 3)
    # A valid xlsx (~5 KB, ~8 members): 5000 // 46 = 108 > 3, so the central
    # directory is counted by signature and the archive refused.
    path = _make_xlsx(tmp_path / "r.xlsx")
    with pytest.raises(ValueError, match="Trop d'entrées dans l'archive"):
        s1._check_ooxml_size(path)
    # A non-zip file of 600 bytes: 600 // 46 = 13 > 3, the pre-check runs first
    # and reports an unreadable archive (no BadZipFile from ZipFile itself).
    junk = tmp_path / "junk.xlsx"
    junk.write_bytes(b"x" * 600)
    with pytest.raises(ValueError, match="Archive illisible"):
        s1._check_ooxml_size(junk)


@pytest.mark.parametrize("member", ["word/vbaProject.bin", "xl/vbaProject.bin", "ppt/vbaProject.bin"])
def test_a_vba_macro_is_refused_by_exact_member_path(tmp_path, member):
    path = _zip_with(tmp_path / "macro.pptx",
                     {"[Content_Types].xml": b"<Types/>", member: b"\x00" * 32})
    with pytest.raises(ValueError, match="Macro VBA refusée"):
        ingest(str(path))


def test_a_member_only_looking_like_a_vba_project_is_not_refused(tmp_path):
    path = _zip_with(tmp_path / "lookalike.xlsx",
                     {"[Content_Types].xml": b"<Types/>", "xl/vbaProject.bin.txt": b"x"})
    s1._check_ooxml_size(path)          # exact paths only: no VBA refusal here


def test_an_oversized_csv_field_is_a_clean_value_error(tmp_path):
    import csv as csv_mod

    old = csv_mod.field_size_limit()
    csv_mod.field_size_limit(10 ** 9)   # the reader's own limit off, to exercise OUR cap
    try:
        path = tmp_path / "big.csv"
        path.write_text("a,b\n" + "x" * (2 * 1024 * 1024) + ",y\n", encoding="utf-8")
        with pytest.raises(ValueError, match=r"champ CSV de 2097152 caractères"):
            ingest(str(path))
    finally:
        csv_mod.field_size_limit(old)


def test_the_csv_readers_own_limit_is_also_a_value_error(tmp_path):
    # Default field limit: the reader raises _csv.Error, wrapped by ingest().
    path = tmp_path / "big.csv"
    path.write_text("a,b\n" + "x" * (2 * 1024 * 1024) + ",y\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unreadable or corrupt csv"):
        ingest(str(path))


def test_a_file_over_the_input_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(s1, "_MAX_INPUT_BYTES", 64)
    for name in ("big.txt", "big.csv"):
        p = tmp_path / name
        p.write_text("x" * 100, encoding="utf-8")
        with pytest.raises(ValueError, match="Fichier trop volumineux"):
            ingest(str(p))


def test_deeply_nested_slide_groups_are_refused(tmp_path, monkeypatch):
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    group = slide.shapes.add_group_shape()
    box = group.shapes.add_textbox(Inches(1), Inches(1), Inches(4), Inches(1))
    box.text_frame.text = f"grouped {IOC}"
    path = tmp_path / "groups.pptx"
    prs.save(str(path))

    assert IOC in ingest(str(path))                 # one level of group is fine
    monkeypatch.setattr(s1, "_MAX_PPTX_GROUP_DEPTH", 0)
    with pytest.raises(ValueError, match="imbriqués sur plus de 0 niveaux"):
        ingest(str(path))


# ── XLSX formulas that read outside the workbook (#1025) ─────────────────────

def _xlsx_with_cells(path: Path, cells: str) -> Path:
    """A workbook whose one sheet "IOC" is exactly the `<c>` elements of row 1,
    so formulas carry a cached value (openpyxl writes none)."""
    wb = openpyxl.Workbook()
    wb.active.title = "IOC"
    base = path.with_suffix(".base.xlsx")
    wb.save(str(base))
    sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             f"<sheetData>{cells}</sheetData></worksheet>")
    with zipfile.ZipFile(base) as src, zipfile.ZipFile(path, "w") as dst:
        for info in src.infolist():
            data = sheet if info.filename == "xl/worksheets/sheet1.xml" else src.read(info)
            dst.writestr(info.filename, data)
    return path


def _formula(ref: str, formula: str, cached: str = "cached", attrs: str = "") -> str:
    formula = formula.replace("&", "&amp;").replace("<", "&lt;")
    value = f"<v>{cached}</v>" if cached else ""
    return f'<c r="{ref}" t="str"><f{attrs}>{formula}</f>{value}</c>'


def _read_with_notes(path: Path) -> tuple[str, list[str]]:
    with s1.ingestion_record():
        text = s1._read_xlsx(path)
        return text, s1.ingestion_notes()


@pytest.mark.parametrize("formula", [
    'WEBSERVICE("http://a.example/x")',
    '_xlfn.WEBSERVICE("http://a.example/x")',
    '_xlfn.filterxml(A2,"//a")',
    '1+_xlfn.IMAGE("http://a.example/i.png")',
    'RTD("prog.id",,"topic")',
    'CALL("kernel32","Beep","JJJ",1,1)',
    'REGISTER.ID("kernel32","Beep")',
    'SQL.REQUEST("DSN=x",,,"select 1")',
    "cmd|' /C calc'!A0",
    "[1]Sheet1!A1",
    "SUM([1]Sheet1!A1:B2)",
    "[book.xlsx]Sheet1!A1",
    "[1]!Name",
    "'[book.xlsx]Other sheet'!A1",
    "'C:\\tmp\\[book.xlsx]Bob''s'!A1",
    "Table1['#Hits]+[1]Sheet1!A1",
    "Table1[Col]&WEBSERVICE(A2)",
    "[@Col]&'[book.xlsx]S'!A1",
    'Table1[Col&WEBSERVICE("http://a.example")',       # a bracket never closed hides nothing
])
def test_the_cached_value_of_a_formula_reading_outside_the_workbook_is_left_out(tmp_path, formula):
    path = _xlsx_with_cells(tmp_path / "ext.xlsx",
                            '<row r="1">' + _formula("A1", formula, "LEAK") + "</row>")

    text, notes = _read_with_notes(path)

    assert text == ""
    assert notes == ["1 XLSX cached values left out, their formula reads outside the workbook (IOC!A1)"]


@pytest.mark.parametrize("formula", [
    "1+1",
    'HYPERLINK("http://a.example/x","a.example")',
    'CONCAT("WEBSERVICE(","cmd|x",")","[1]Sheet1!A1")',
    "SUM(Table1[Col])",
    "Table1[[#This Row],[Col]]*2",
    "[@Col]&Sheet2!A1",
    "'a|CALL('!A1",
    "MYCALL(A2)+My.CALL(A2)",
    "Table1['#Hits]+Table1['#Miss]",
    "[@['#]]&[@['#]]",
    "SUM(Table1[API call (count)])",
    "Table1[Screenshot Image (url)]",
    "COUNTA(Table1[IP|Port])",
    "Table1[a']b (x|y)]",
])
def test_any_other_formula_keeps_its_cached_value(tmp_path, formula):
    path = _xlsx_with_cells(tmp_path / "in.xlsx",
                            '<row r="1">' + _formula("A1", formula) + "</row>")

    text, notes = _read_with_notes(path)

    assert text == "IOC!A1 = cached"
    assert notes == []


def test_external_formulas_are_counted_in_one_bounded_note(tmp_path):
    cells = "".join(_formula(f"{col}1", 'WEBSERVICE("http://a.example")') for col in "ABCDEFG")
    cells += '<c r="H1" t="str"><v>kept</v></c>'
    # An external formula never calculated has no value to leave out.
    cells += _formula("I1", 'WEBSERVICE("http://a.example")', cached="")
    path = _xlsx_with_cells(tmp_path / "many.xlsx", f'<row r="1">{cells}</row>')

    text, notes = _read_with_notes(path)

    assert text == "IOC!H1 = kept"
    assert notes == ["7 XLSX cached values left out, their formula reads outside the workbook "
                     "(IOC!A1, IOC!B1, IOC!C1, IOC!D1, IOC!E1, ...)"]


def test_shared_and_array_external_formulas_cover_their_other_cells(tmp_path):
    cells = ('<row r="1">'
             + _formula("A1", "[1]S!A1", "one", ' t="shared" si="0" ref="A1:A2"')
             + _formula("B1", "[1]S!A1:A3", "two", ' t="array" ref="B1:B3"')
             + '<c r="C1" t="str"><v>kept</v></c></row>'
             '<row r="2"><c r="A2" t="str"><f t="shared" si="0"/><v>three</v></c>'
             '<c r="B2" t="str"><v>four</v></c></row>'
             '<row r="3"><c r="B3" t="str"><v>five</v></c></row>'
             '<row r="4"><c r="B4" t="str"><v>after</v></c></row>')
    path = _xlsx_with_cells(tmp_path / "spill.xlsx", cells)

    text, notes = _read_with_notes(path)

    assert text.splitlines() == ["IOC!C1 = kept", "IOC!B4 = after"]
    assert notes and notes[0].startswith("5 XLSX cached values left out")


@pytest.mark.parametrize("fails", [False, True])
def test_the_workbook_is_opened_once_for_its_values_and_closed(tmp_path, monkeypatch, fails):
    path = _make_xlsx(tmp_path / "ioc.xlsx")
    real, opened, closed = openpyxl.load_workbook, [], []

    def load(**kwargs):
        wb = real(**kwargs)
        opened.append(kwargs["data_only"])
        close = wb.close
        wb.close = lambda: closed.append(True) or close()
        return wb

    monkeypatch.setattr(s1.openpyxl, "load_workbook", load)
    if fails:
        def broken(value):
            raise RuntimeError("boom")

        monkeypatch.setattr(s1, "_cell_text", broken)
        with pytest.raises(RuntimeError):
            s1._read_xlsx(path)
    else:
        s1._read_xlsx(path)

    assert opened == [True] and closed == [True]


def _shared_column(formula: str, count: int) -> str:
    """A shared formula held by A1 and reused by the `count` - 1 cells below it."""
    head = ('<row r="1">' + _formula("A1", formula, "v1", f' t="shared" si="0" ref="A1:A{count}"')
            + "</row>")
    return head + "".join(f'<row r="{n}"><c r="A{n}" t="str"><f t="shared" si="0"/><v>v{n}</v></c></row>'
                          for n in range(2, count + 1))


def test_the_cells_of_an_external_shared_formula_inherit_its_verdict(tmp_path):
    path = _xlsx_with_cells(tmp_path / "s.xlsx", _shared_column('WEBSERVICE("http://a.example")', 3))
    text, notes = _read_with_notes(path)
    assert text == ""
    assert notes == ["3 XLSX cached values left out, their formula reads outside the workbook "
                     "(IOC!A1, IOC!A2, IOC!A3)"]


def test_an_ordinary_shared_formula_keeps_every_cached_value(tmp_path):
    path = _xlsx_with_cells(tmp_path / "s.xlsx", _shared_column("B1*2", 3))
    text, notes = _read_with_notes(path)
    assert text.splitlines() == ["IOC!A1 = v1", "IOC!A2 = v2", "IOC!A3 = v3"]
    assert notes == []


def test_a_shared_formula_openpyxl_cannot_translate_does_not_stop_the_read(tmp_path):
    # Held by B2 and reused one row and column earlier: the reference leaves the sheet.
    cells = ('<row r="2">' + _formula("B2", "A1", "one", ' t="shared" si="0" ref="A1:B2"') + "</row>"
             '<row r="3"><c r="A3" t="str"><f t="shared" si="0"/><v>two</v></c></row>')
    path = _xlsx_with_cells(tmp_path / "t.xlsx", cells)
    with pytest.raises(Exception, match="(?i)range|translat|reference"):
        wb = openpyxl.load_workbook(path, read_only=True, data_only=False)
        try:
            list(wb.active.iter_rows())
        finally:
            wb.close()

    text, notes = _read_with_notes(path)

    assert text.splitlines() == ["IOC!B2 = one", "IOC!A3 = two"]
    assert notes == []


def test_a_long_shared_formula_is_tested_once_however_many_cells_share_it(tmp_path, monkeypatch):
    path = _xlsx_with_cells(tmp_path / "long.xlsx", _shared_column("+".join(["B1"] * 2000), 500))
    real, tested = s1._reads_outside_workbook, []
    monkeypatch.setattr(s1, "_reads_outside_workbook", lambda f: tested.append(len(f)) or real(f))

    text, _ = _read_with_notes(path)

    assert len(text.splitlines()) == 500
    assert len(tested) == 1


def test_formulas_that_cannot_be_read_leave_the_workbook_read_with_one_note(tmp_path):
    # openpyxl accepts a DOCTYPE, the formula check refuses it.
    path = _xlsx_with_cells(tmp_path / "d.xlsx",
                            '<row r="1">' + _formula("A1", "[1]S!A1") + "</row>")
    with zipfile.ZipFile(path) as src:
        parts = {name: src.read(name) for name in src.namelist()}
    parts["xl/worksheets/sheet1.xml"] = b"<!DOCTYPE worksheet>" + parts["xl/worksheets/sheet1.xml"]
    with zipfile.ZipFile(path, "w") as dst:
        for name, data in parts.items():
            dst.writestr(name, data)

    text, notes = _read_with_notes(path)

    assert text == "IOC!A1 = cached"
    assert notes == ["XLSX formulas could not be checked: DTDForbidden"]


def test_formulas_without_a_value_count_against_the_cell_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(s1, "_MAX_XLSX_CELLS", 3)
    cells = "".join(f'<c r="A{n}"><f t="array" ref="A{n}">[1]S!A1</f></c>' for n in range(1, 10))
    path = _xlsx_with_cells(tmp_path / "f.xlsx", f'<row r="1">{cells}</row>')
    with s1.ingestion_record(), zipfile.ZipFile(path) as zf:
        found = s1._ExternalCells()
        with zf.open("xl/worksheets/sheet1.xml") as stream:
            assert s1._xlsx_external_cells(stream, found, 3) < 0
    assert len(found.arrays) == 3


def test_an_interrupted_check_gives_one_note_for_a_workbook_of_two_sheets(tmp_path, monkeypatch):
    path = tmp_path / "two.xlsx"
    wb = openpyxl.Workbook()
    for ws in (wb.active, wb.create_sheet("B")):
        ws["A1"], ws["A2"] = "x", "y"
    wb.save(str(path))

    def broken(*args):
        raise ValueError("boom")

    monkeypatch.setattr(s1, "_xlsx_external_cells", broken)
    text, notes = _read_with_notes(path)

    assert len(text.splitlines()) == 4
    assert notes == ["XLSX formulas could not be checked: ValueError"]


def _workbook_parts(path: Path, target: str) -> Path:
    ns = "http://schemas.openxmlformats.org"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/workbook.xml",
                    f'<workbook xmlns="{ns}/spreadsheetml/2006/main" '
                    f'xmlns:r="{ns}/officeDocument/2006/relationships">'
                    '<sheets><sheet name="S" sheetId="1" r:id="r1"/></sheets></workbook>')
        zf.writestr("xl/_rels/workbook.xml.rels",
                    f'<Relationships xmlns="{ns}/package/2006/relationships"><Relationship Id="r1" '
                    f'Type="{ns}/officeDocument/2006/relationships/worksheet" Target="{target}"/>'
                    "</Relationships>")
        zf.writestr("xl/worksheets/sheet1.xml", "<x/>")
    return path


@pytest.mark.parametrize("target", ["worksheets/sheet1.xml", "/xl/worksheets/sheet1.xml",
                                    "../xl/worksheets/sheet1.xml"])
def test_a_sheet_member_is_resolved_from_a_relative_or_absolute_target(tmp_path, target):
    with zipfile.ZipFile(_workbook_parts(tmp_path / "w.zip", target)) as zf:
        assert s1._xlsx_sheet_members(zf) == ["xl/worksheets/sheet1.xml"]


@pytest.mark.parametrize("target", ["../../etc/passwd", "/etc/passwd", "worksheets/absent.xml"])
def test_a_sheet_target_outside_the_archive_is_refused(tmp_path, target):
    with zipfile.ZipFile(_workbook_parts(tmp_path / "w.zip", target)) as zf:
        with pytest.raises(ValueError, match="outside the archive"):
            s1._xlsx_sheet_members(zf)
