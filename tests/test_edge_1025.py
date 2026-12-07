"""Edge cases of the office ingestion (#1025, ADR-0113) from the review's limit list.

Every hostile OOXML container here is built in pure Python (zipfile + struct):
a lying header, a ZIP64 lie, an encrypted flag, a bad CRC, duplicate member
names, a polyglot, ...  The contract under test: ingest() (and the readers
behind it) answers ValueError — never another exception, never a huge
allocation — and the caps (entries, slides, cells, rows, field, input size)
hold.  Extension handling is asserted consistent between the CLI (main) and
the API (api/routes/upload.py).
"""
from __future__ import annotations

import csv as csv_mod
import io
import re
import socket
import struct
import warnings
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

import openpyxl
import pytest
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE
from pptx.util import Inches

import main
from api.paths import uploads_dir
from api.routes import upload as upload_route
from pipeline import stage1_ingestion as s1
from pipeline.stage1_ingestion import extract_reference_date, ingest

IOC = "185.220.101.45"

_CORE_XML = (
    b'<?xml version="1.0"?><cp:coreProperties '
    b'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    b'xmlns:dcterms="http://purl.org/dc/terms/">'
    b"<dcterms:created>2024-01-02T03:04:05Z</dcterms:created></cp:coreProperties>"
)


# ── Builders: office files in pure Python (zipfile/struct stdlib) ────────────

def _zip_bytes(members: dict[str, bytes], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compress) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _rewrite_zip(path: Path, transform) -> Path:
    """Read every member of `path`, let `transform` edit the dict, write it back."""
    with zipfile.ZipFile(path) as zin:
        members = {name: zin.read(name) for name in zin.namelist()}
    members = transform(members)
    path.write_bytes(_zip_bytes(members))
    return path


def _make_xlsx(path: Path, cells: dict[str, str] | None = None) -> Path:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "IOC"
    ws["A1"] = "ip"
    ws["B1"] = IOC
    for ref, value in (cells or {}).items():
        ws[ref] = value
    wb.save(str(path))
    return path


def _make_pptx(path: Path) -> Path:
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])          # Blank
    box = slide.shapes.add_textbox(Inches(1), Inches(1), Inches(6), Inches(1))
    box.text_frame.text = f"C2 used {IOC}."
    prs.save(str(path))
    return path


def _lying_zip(path: Path, member: str, declared: int, real: bytes) -> Path:
    """A raw zip whose header DECLARES `declared` uncompressed bytes while the
    deflate stream really holds `real` (CRC of the first `declared` bytes, so
    the read itself succeeds): a read must return only the declared bytes."""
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


def _zip64_zip(path: Path, member: str, real: bytes, declared: int) -> Path:
    """Same lie, but > 4 GiB: the sizes live in a ZIP64 extra field (0x0001) of
    the central directory, with 0xFFFFFFFF placeholders in both headers."""
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    stream = comp.compress(real) + comp.flush()
    crc = zlib.crc32(real)
    name = member.encode()
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 45, 0, 8, 0, 0, crc,
                        0xFFFFFFFF, 0xFFFFFFFF, len(name), 0) + name + stream
    extra = struct.pack("<HHQQ", 0x0001, 16, declared, len(stream))
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 45, 45, 0, 8, 0, 0, crc,
                          0xFFFFFFFF, 0xFFFFFFFF, len(name), len(extra), 0, 0, 0, 0, 0) + name + extra
    z64_eocd = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1,
                           len(central), len(local))
    z64_loc = struct.pack("<IIQI", 0x07064B50, 0, len(local) + len(central), 1)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    path.write_bytes(local + central + z64_eocd + z64_loc + eocd)
    return path


def _flip_flag_bit(path: Path, bit: int = 0x1) -> Path:
    """Set a general-purpose flag bit (0x1 = encrypted) in every local and
    central header, leaving everything else intact."""
    data = bytearray(path.read_bytes())
    pos = 0
    while True:
        i = data.find(b"PK\x03\x04", pos)
        if i < 0:
            break
        data[i + 6] |= bit
        pos = i + 4
    pos = 0
    while True:
        j = data.find(b"PK\x01\x02", pos)
        if j < 0:
            break
        data[j + 8] |= bit
        pos = j + 4
    path.write_bytes(bytes(data))
    return path


def _corrupt_member_data(path: Path, member: str) -> Path:
    """Rebuild the archive STORED, then flip one byte of `member`'s data: the
    decompression succeeds but the CRC-32 no longer matches."""
    with zipfile.ZipFile(path) as zin:
        members = {name: zin.read(name) for name in zin.namelist()}
    path.write_bytes(_zip_bytes(members, compress=zipfile.ZIP_STORED))
    data = bytearray(path.read_bytes())
    pos = 0
    while data[pos:pos + 4] == b"PK\x03\x04":
        nlen, elen = struct.unpack("<HH", bytes(data[pos + 26:pos + 30]))
        csize = struct.unpack("<I", bytes(data[pos + 18:pos + 22]))[0]
        name = bytes(data[pos + 30:pos + 30 + nlen]).decode()
        if name == member:
            data[pos + 30 + nlen + elen] ^= 0xFF
            break
        pos += 30 + nlen + elen + csize
    path.write_bytes(bytes(data))
    return path


def _nested_groups_pptx(path: Path, depth: int) -> Path:
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    group = slide.shapes.add_group_shape()
    for _ in range(depth - 1):
        group = group.shapes.add_group_shape()
    box = group.shapes.add_textbox(Inches(1), Inches(1), Inches(4), Inches(1))
    box.text_frame.text = f"deep {IOC}"
    prs.save(str(path))
    return path


def _many_slides_pptx(path: Path, n: int) -> Path:
    """A presentation.xml with `n` sldId entries all pointing at one slide
    part: n slides for the price of one (the cap counts sldId entries)."""
    _make_pptx(path)
    with zipfile.ZipFile(path) as zin:
        members = {name: zin.read(name) for name in zin.namelist()}
    pres = members["ppt/presentation.xml"].decode()
    rid = re.search(r'r:id="(rId\d+)"/>', pres[pres.find("<p:sldIdLst>"):]).group(1)
    extra = "".join(f'<p:sldId id="{256 + i}" r:id="{rid}"/>' for i in range(1, n))
    members["ppt/presentation.xml"] = pres.replace("</p:sldIdLst>", extra + "</p:sldIdLst>").encode()
    path.write_bytes(_zip_bytes(members))
    return path


def _blank_pptx(path: Path) -> Path:
    """One blank slide, no shape at all."""
    prs = Presentation()
    prs.slides.add_slide(prs.slide_layouts[6])
    prs.save(str(path))
    return path


def _smartart_only_slide(path: Path) -> Path:
    """Inject a SmartArt graphicFrame (diagram data, no text) into the slide."""
    _blank_pptx(path)
    def transform(members):
        gf = (
            '<p:graphicFrame xmlns:dgm="http://schemas.openxmlformats.org/drawingml/2006/diagram" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<p:nvGraphicFramePr><p:cNvPr id="99" name="SmartArt"/><p:cNvGraphicFramePr/><p:nvPr/>'
            "</p:nvGraphicFramePr>"
            '<p:xfrm><a:off x="0" y="0"/><a:ext cx="100" cy="100"/></p:xfrm>'
            '<a:graphic><a:graphicData uri="http://schemas.microsoft.com/office/drawing/2008/diagram">'
            '<dgm:relIds r:dm="rId100" r:lo="rId101" r:qs="rId102" r:cs="rId103"/>'
            "</a:graphicData></a:graphic></p:graphicFrame>"
        )
        xml = members["ppt/slides/slide1.xml"].decode()
        members["ppt/slides/slide1.xml"] = xml.replace("</p:spTree>", gf + "</p:spTree>").encode()
        return members
    return _rewrite_zip(path, transform)


# ── 1. Lying header: bounded read, clean ValueError when caps are exceeded ───

def test_the_zip_read_block_is_bounded_to_1_mb():
    assert s1.zipfile.ZipExtFile.MAX_N == 1 << 20


def test_a_lying_header_is_read_bounded_to_its_declared_size(tmp_path):
    # Declared 100 bytes, really 5 MiB: the read returns exactly the 100
    # declared bytes — the assertion is on the size READ, never on memory.
    path = _lying_zip(tmp_path / "lying.xlsx", "xl/worksheets/sheet1.xml", 100, bytes(5 * 1024 * 1024))
    s1._check_ooxml_size(path)                       # the DECLARED sum is tiny: passes
    with zipfile.ZipFile(path) as zf:
        data = zf.read("xl/worksheets/sheet1.xml")
    assert len(data) == 100
    with pytest.raises(ValueError, match="unreadable or corrupt xlsx"):
        ingest(str(path))


def test_a_lying_header_above_the_uncompressed_cap_is_refused(tmp_path):
    # Declared 600 MB (> the 512 MB sum cap), really a few bytes.
    path = _lying_zip(tmp_path / "lying_big.xlsx", "xl/worksheets/sheet1.xml",
                      600 * 1024 * 1024, b"<x/>" * 10)
    with pytest.raises(ValueError, match="trop volumineux"):
        s1._check_ooxml_size(path)
    with pytest.raises(ValueError, match="trop volumineux"):
        ingest(str(path))


# ── 2. ZIP64 > 4 GiB declared ────────────────────────────────────────────────

def test_a_zip64_declaring_5_gib_is_refused_and_never_inflated(tmp_path, monkeypatch):
    path = _zip64_zip(tmp_path / "zip64.xlsx", "xl/worksheets/sheet1.xml", b"<x/>" * 10, 5 * 1024 ** 3)
    with zipfile.ZipFile(path) as zf:
        assert zf.infolist()[0].file_size == 5 * 1024 ** 3      # the lie is seen
    with pytest.raises(ValueError, match="trop volumineux"):
        s1._check_ooxml_size(path)
    with pytest.raises(ValueError, match="trop volumineux"):
        ingest(str(path))
    # With the sum cap raised, the read still returns only the real bytes:
    # nothing tries to inflate the declared 5 GiB.
    monkeypatch.setattr(s1, "_MAX_DOCX_UNCOMPRESSED_BYTES", 8 * 1024 ** 3)
    with zipfile.ZipFile(path) as zf:
        assert len(zf.read("xl/worksheets/sheet1.xml")) == 40


# ── 3. > 50 000 entries: refused on the file size BEFORE infolist ────────────

def _forbid_infolist(monkeypatch):
    def forbidden(self):
        raise AssertionError("infolist() must not be called: the pre-check fires first")

    monkeypatch.setattr(zipfile.ZipFile, "infolist", forbidden)


def _central_directory_only(path, entries: int):
    """A file that is nothing but `entries` central-directory headers and an
    end-of-central-directory record pointing at them: what the pre-check counts."""
    cd = (b"PK\x01\x02" + b"\x00" * 42) * entries          # 46 bytes per header, no name
    eocd = (b"PK\x05\x06" + b"\x00" * 4 + (0xFFFF).to_bytes(2, "little") * 2
            + len(cd).to_bytes(4, "little") + (0).to_bytes(4, "little") + b"\x00\x00")
    path.write_bytes(cd + eocd)
    return path


def test_the_entry_cap_precheck_fires_before_infolist(tmp_path, monkeypatch):
    assert s1._MAX_OOXML_ENTRIES == 50_000 and s1._MIN_ZIP_ENTRY_BYTES == 46
    _forbid_infolist(monkeypatch)
    # 50 001 central-directory headers: counted without a ZipInfo, refused.
    many = _central_directory_only(tmp_path / "many.xlsx", 50_001)
    with pytest.raises(ValueError, match="Trop d'entrées dans l'archive"):
        s1._check_ooxml_size(many)


def test_a_big_file_that_is_no_zip_is_refused_before_infolist(tmp_path, monkeypatch):
    # Large enough to trigger the count (size // 46 > 50 000) but with no
    # end-of-central-directory record: refused as unreadable, still before infolist.
    _forbid_infolist(monkeypatch)
    junk = tmp_path / "junk.xlsx"
    junk.write_bytes(b"x" * (50_001 * 46))
    with pytest.raises(ValueError, match="Archive illisible"):
        s1._check_ooxml_size(junk)


# ── 4. Encrypted member (flag 0x1) ──────────────────────────────────────────

def test_an_encrypted_member_is_refused_with_a_clean_value_error(tmp_path):
    path = _make_xlsx(tmp_path / "enc.xlsx")
    _flip_flag_bit(path, 0x1)
    with zipfile.ZipFile(path) as zf:
        with pytest.raises(RuntimeError, match="encrypted"):
            zf.read("xl/workbook.xml")
    s1._check_ooxml_size(path)                       # metadata-only: passes
    with pytest.raises(ValueError, match="unreadable or corrupt xlsx"):
        ingest(str(path))


# ── 5. Bad CRC-32 ────────────────────────────────────────────────────────────

def test_a_bad_crc32_is_refused_with_a_clean_value_error(tmp_path):
    path = _make_xlsx(tmp_path / "badcrc.xlsx")
    _corrupt_member_data(path, "xl/workbook.xml")
    with pytest.raises(ValueError, match="unreadable or corrupt xlsx") as excinfo:
        ingest(str(path))
    assert "Bad CRC-32" in str(excinfo.value)


# ── 6. Duplicate member names ────────────────────────────────────────────────

def test_duplicate_member_names_read_the_last_entry_deterministically(tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)          # zipfile warns on duplicates
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("docProps/core.xml", _CORE_XML)
            zf.writestr("docProps/core.xml", b"<junk/>")
        path = tmp_path / "dup.xlsx"
        path.write_bytes(buf.getvalue())
    with zipfile.ZipFile(path) as zf:
        assert [i.filename for i in zf.infolist()] == ["docProps/core.xml"] * 2
        assert zf.read("docProps/core.xml") == b"<junk/>"     # last wins
    assert s1._ooxml_created_date(path) is None               # junk has no dcterms:created


def test_a_junk_duplicate_of_a_parser_part_is_a_clean_value_error(tmp_path):
    path = _make_xlsx(tmp_path / "dupjunk.xlsx")
    def transform(members):
        members["xl/workbook.xml"] = b"<junk-not-xml"          # appended last: wins
        return members
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        _rewrite_zip(path, transform)
        with pytest.raises(ValueError, match="unreadable or corrupt xlsx"):
            ingest(str(path))


# ── 7. Polyglot: junk bytes before and after the zip ─────────────────────────

def test_a_polyglot_with_junk_around_the_zip_is_still_read(tmp_path):
    path = tmp_path / "poly.xlsx"
    path.write_bytes(b"JUNK-PREFIX-" + _make_xlsx(tmp_path / "base.xlsx").read_bytes() + b"-JUNK-SUFFIX")
    text = ingest(str(path))
    assert f"IOC!B1 = {IOC}" in text.splitlines()
    assert extract_reference_date(str(path)) is not None or s1._ooxml_created_date(path) is not None


# ── 8. PPTX group nesting: depth 10 OK, 11 refused ───────────────────────────

def test_group_nesting_is_bounded_at_10_levels(tmp_path):
    ok = _nested_groups_pptx(tmp_path / "g10.pptx", 10)
    assert IOC in ingest(str(ok))
    deep = _nested_groups_pptx(tmp_path / "g11.pptx", 11)
    assert s1._MAX_PPTX_GROUP_DEPTH == 10
    with pytest.raises(ValueError, match="imbriqués sur plus de 10 niveaux"):
        ingest(str(deep))


# ── 9. Slides with only a chart / SmartArt / picture ─────────────────────────

def test_a_picture_only_or_smartart_only_slide_yields_an_empty_body(tmp_path):
    pic = _blank_pptx(tmp_path / "pic.pptx")
    png = bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000d49444154789c626001000000ffff03000006000557bfabd40000000049454e44ae426082")
    prs = Presentation(str(pic))
    prs.slides[0].shapes.add_picture(io.BytesIO(png), Inches(1), Inches(1), Inches(2), Inches(2))
    prs.save(str(pic))
    assert ingest(str(pic)) == "[Diapositive 1]"               # header only, no crash

    smart = _smartart_only_slide(tmp_path / "smart.pptx")
    assert ingest(str(smart)) == "[Diapositive 1]"


def test_a_chart_only_slide_is_refused_by_the_nested_archive_guard(tmp_path):
    # A chart embeds an .xlsx workbook part: refused as a nested archive.
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    chart_data = CategoryChartData()
    chart_data.categories = ["a", "b"]
    chart_data.add_series("s", (1, 2))
    slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(1), Inches(1),
                           Inches(6), Inches(4), chart_data)
    path = tmp_path / "chart.pptx"
    prs.save(str(path))
    with pytest.raises(ValueError, match="archive imbriquée refusé"):
        ingest(str(path))


# ── 10. Slide cap: 5 000 ─────────────────────────────────────────────────────

def test_the_slide_count_is_capped_at_5000(tmp_path):
    assert s1._MAX_PPTX_SLIDES == 5_000
    path = _many_slides_pptx(tmp_path / "many.pptx", 5_001)
    text = ingest(str(path))
    assert text.count("[Diapositive ") == 5_000


# ── 11. Corrupt sharedStrings.xml ────────────────────────────────────────────

def test_a_corrupt_shared_strings_part_is_a_clean_value_error(tmp_path):
    path = _make_xlsx(tmp_path / "ss.xlsx")
    def transform(members):
        xml = members["xl/worksheets/sheet1.xml"].decode()
        xml = re.sub(r'<c r="([AB]1)"[^>]*>.*?</c>', r'<c r="\1" t="s"><v>0</v></c>', xml, flags=re.S)
        members["xl/worksheets/sheet1.xml"] = xml.encode()
        members["xl/sharedStrings.xml"] = b"this is not xml at all <<<"
        return members
    _rewrite_zip(path, transform)
    with pytest.raises(ValueError, match="unreadable or corrupt xlsx"):
        ingest(str(path))


# ── 12. XLSX external link: no network, ever ─────────────────────────────────

def test_an_external_link_never_triggers_a_network_call(tmp_path, monkeypatch):
    path = _make_xlsx(tmp_path / "ext.xlsx")
    def transform(members):
        ct = members["[Content_Types].xml"].decode()
        ct = ct.replace("</Types>", '<Override PartName="/xl/externalLinks/externalLink1.xml" '
                        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/></Types>')
        members["[Content_Types].xml"] = ct.encode()
        rels = members["xl/_rels/workbook.xml.rels"].decode()
        rels = rels.replace("</Relationships>", '<Relationship Id="rIdExt1" Type="http://schemas.openxmlformats.org/'
                          'officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/>'
                          "</Relationships>")
        members["xl/_rels/workbook.xml.rels"] = rels.encode()
        members["xl/externalLinks/externalLink1.xml"] = (
            b'<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            b'<externalBook r:id="rId1"><sheetNames><sheetName val="Evil"/></sheetNames></externalBook></externalLink>')
        members["xl/externalLinks/_rels/externalLink1.xml.rels"] = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            b'externalLinkPath" Target="http://evil.example.com/payload.csv" TargetMode="External"/></Relationships>')
        return members
    _rewrite_zip(path, transform)

    def guard(*args, **kwargs):
        raise AssertionError(f"network call attempted: {args}")

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket.socket, "connect_ex", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    monkeypatch.setattr(socket, "getaddrinfo", guard)
    text = ingest(str(path))                       # must not raise
    assert f"IOC!B1 = {IOC}" in text.splitlines()


# ── 13. Formula WITH a cached value: the value is served ─────────────────────

def test_a_formula_with_a_cached_value_serves_the_value(tmp_path):
    path = _make_xlsx(tmp_path / "f.xlsx", {"A2": "formula", "B2": "=1+1"})
    def transform(members):
        xml = members["xl/worksheets/sheet1.xml"].decode()
        xml = re.sub(r'<c r="B2"[^>]*>.*?</c>', '<c r="B2"><f>1+1</f><v>42</v></c>', xml, flags=re.S)
        members["xl/worksheets/sheet1.xml"] = xml.encode()
        return members
    _rewrite_zip(path, transform)
    text = ingest(str(path))
    assert "IOC!B2 = 42" in text.splitlines()
    assert "=1+1" not in text                       # the formula itself is never shown


# ── 14. Cell cap: 500 000 ────────────────────────────────────────────────────

def test_the_cell_count_is_capped(tmp_path, monkeypatch):
    assert s1._MAX_XLSX_CELLS == 500_000
    wb = openpyxl.Workbook()
    ws = wb.active
    for row in range(1, 6):
        ws.cell(row=row, column=1, value=f"v{row}")
    path = tmp_path / "cells.xlsx"
    wb.save(str(path))
    monkeypatch.setattr(s1, "_MAX_XLSX_CELLS", 3)
    assert ingest(str(path)).splitlines() == ["Sheet!A1 = v1", "Sheet!A2 = v2", "Sheet!A3 = v3"]


# ── 15. Row with huge spans / lying dimension stays bounded ──────────────────

def test_a_row_with_huge_spans_and_a_lying_dimension_yields_only_real_cells(tmp_path):
    path = _make_xlsx(tmp_path / "spans.xlsx")
    def transform(members):
        xml = members["xl/worksheets/sheet1.xml"].decode()
        xml = xml.replace('<dimension ref="A1:B1"/>', '<dimension ref="A1:XFD1048576"/>')
        xml = xml.replace('<row r="1"', '<row r="1" spans="1:16384"')
        members["xl/worksheets/sheet1.xml"] = xml.encode()
        return members
    _rewrite_zip(path, transform)
    assert ingest(str(path)).splitlines() == ["IOC!A1 = ip", f"IOC!B1 = {IOC}"]


# ── 16. CSV limits ───────────────────────────────────────────────────────────

def test_a_nul_byte_in_a_csv_field_does_not_crash_or_split_the_row(tmp_path):
    # CPython 3.14's csv reader accepts NUL inside a field: the contract is
    # "no unhandled exception, the row stays whole", not a crash.
    path = tmp_path / "nul.csv"
    path.write_text("a,b\nx\x00y,2\n", encoding="utf-8")
    assert ingest(str(path)).splitlines() == ["L1 : a | b", "L2 : x\x00y | 2"]


def test_a_csv_field_of_exactly_1_mib_passes_and_1_mib_plus_1_is_refused(tmp_path):
    old = csv_mod.field_size_limit()
    csv_mod.field_size_limit(10 ** 9)              # lift the reader's own limit to reach OURS
    try:
        exact = tmp_path / "exact.csv"
        exact.write_text("a\n" + "x" * (1024 * 1024) + "\n", encoding="utf-8")
        assert ingest(str(exact)).splitlines()[1].startswith("L2 : x")
        over = tmp_path / "over.csv"
        over.write_text("a\n" + "x" * (1024 * 1024 + 1) + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match=r"champ CSV de 1048577 caractères"):
            ingest(str(over))
    finally:
        csv_mod.field_size_limit(old)


def test_the_csv_row_count_is_capped(tmp_path, monkeypatch):
    assert s1._MAX_CSV_ROWS == 200_000
    path = tmp_path / "rows.csv"
    path.write_text("".join(f"l{i}\n" for i in range(1, 6)), encoding="utf-8")
    monkeypatch.setattr(s1, "_MAX_CSV_ROWS", 3)
    assert ingest(str(path)).splitlines() == ["L1 : l1", "L2 : l2", "L3 : l3"]


def test_a_bad_sniff_falls_back_to_the_comma_dialect(tmp_path):
    path = tmp_path / "sniff.csv"
    path.write_text("justonelongcolumn\nsecond line here\n", encoding="utf-8")
    assert ingest(str(path)).splitlines() == ["L1 : justonelongcolumn", "L2 : second line here"]


def test_cr_only_line_endings_are_rows(tmp_path):
    path = tmp_path / "cr.csv"
    path.write_text("a,b\rc,d\r", encoding="utf-8")
    assert ingest(str(path)).splitlines() == ["L1 : a | b", "L2 : c | d"]


def test_a_bom_with_a_semicolon_dialect_is_sniffed(tmp_path):
    path = tmp_path / "bom.csv"
    path.write_bytes("a;b\n1;2\n".encode("utf-8-sig"))
    assert ingest(str(path)).splitlines() == ["L1 : a | b", "L2 : 1 | 2"]


def test_the_cli_refuses_a_file_over_the_50_mb_cap(monkeypatch, tmp_path, capsys):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", None)
    for var in ("PIPELINE_DISABLED_STAGES", "STIX_TLP", "TTP_MODE"):
        monkeypatch.delenv(var, raising=False)
    reports = tmp_path / "in"
    reports.mkdir()
    (reports / "big.csv").write_text("x" * 100, encoding="utf-8")
    monkeypatch.setattr(s1, "_MAX_INPUT_BYTES", 64)            # the real cap is 50 MB

    def stub(file, output, *args):
        ingest(file)                                           # raises on the too-big file
        return True

    monkeypatch.setattr(main, "run_pipeline", stub)
    monkeypatch.setattr("sys.argv", ["main.py", "--no-llm", "--input-dir", str(reports),
                                     "--output-dir", str(tmp_path / "out")])
    try:
        main.main()
    except SystemExit as exc:
        code = 0 if exc.code is None else exc.code
    else:
        code = 0
    out = capsys.readouterr().out
    assert code == 1
    assert "trop volumineux" in out
    assert "✖  big.csv" in out
    assert "Traceback" not in out


# ── 17. Extensions: case and double extensions, CLI/API consistent ──────────

def test_an_uppercase_extension_is_accepted_like_a_lowercase_one(tmp_path):
    path = tmp_path / "REPORT.PPTX"
    path.write_bytes(_make_pptx(tmp_path / "base.pptx").read_bytes())
    assert IOC in ingest(str(path))
    for name in ("REPORT.PPTX", "Data.CSV", "ioc.XLSX"):
        suffix = Path(name).suffix.lower()
        assert suffix in main.SUPPORTED_EXTENSIONS
        assert suffix in upload_route.SUPPORTED


def test_a_double_extension_is_decided_by_the_last_suffix_everywhere(tmp_path):
    as_txt = tmp_path / "a.csv.txt"
    as_txt.write_text("a,b\n1,2\n", encoding="utf-8")
    assert ingest(str(as_txt)) == "a,b\n1,2\n"                  # read as plain text
    as_csv = tmp_path / "a.txt.csv"
    as_csv.write_text("a,b\n1,2\n", encoding="utf-8")
    assert ingest(str(as_csv)).splitlines() == ["L1 : a | b", "L2 : 1 | 2"]
    for name in ("a.csv.txt", "a.txt.csv", "report.PPTX.exe.csv"):
        suffix = Path(name).suffix.lower()
        assert (suffix in main.SUPPORTED_EXTENSIONS) == (suffix in upload_route.SUPPORTED)


# ── 18. docProps/core.xml with a lying header: bounded read ──────────────────

def test_a_zip64_lying_core_xml_is_refused_then_read_bounded(tmp_path, monkeypatch):
    path = _zip64_zip(tmp_path / "core64.xlsx", "docProps/core.xml", _CORE_XML, 5 * 1024 ** 3)
    with pytest.raises(ValueError, match="trop volumineux"):
        s1._check_ooxml_size(path)
    # Cap raised: the metadata read still returns only the real bytes (no 5 GiB
    # allocation) and parses them.
    monkeypatch.setattr(s1, "_MAX_DOCX_UNCOMPRESSED_BYTES", 8 * 1024 ** 3)
    assert s1._ooxml_created_date(path).year == 2024
    assert extract_reference_date(str(path)).year == 2024


def test_a_core_xml_over_1_mb_is_refused(tmp_path):
    path = _make_xlsx(tmp_path / "bigcore.xlsx")
    big = (b'<?xml version="1.0"?><cp:coreProperties '
           b'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
           b'xmlns:dcterms="http://purl.org/dc/terms/"><dcterms:created>2024-01-02T03:04:05Z'
           b"</dcterms:created><x>" + b"y" * (2 * 1024 * 1024) + b"</x></cp:coreProperties>")
    _rewrite_zip(path, lambda m: {**m, "docProps/core.xml": big})
    with pytest.raises(ValueError, match="docProps/core.xml fait plus de"):
        s1._ooxml_created_date(path)
    assert extract_reference_date(str(path)) is None           # best-effort: degrades to None


# ── API upload: the same extension rules as the CLI ─────────────────────────

@pytest.fixture()
def uploads():
    path = uploads_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.fixture()
def client(temp_db_client):
    import api.main

    api.main.limiter.reset()
    with patch("api.worker.run_pipeline_async", return_value="started") as spawn:
        temp_db_client.spawn = spawn
        yield temp_db_client


def _upload(client, filename: str, content: bytes):
    return client.post("/api/upload", files={"file": (filename, io.BytesIO(content),
                                                       "application/octet-stream")})


def test_the_api_accepts_an_uppercase_pptx_and_stores_its_lowercase_suffix(client, uploads):
    buf = io.BytesIO()
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "Report"
    slide.placeholders[1].text = f"C2 {IOC}"
    prs.save(buf)
    resp = _upload(client, "REPORT.PPTX", buf.getvalue())
    assert resp.status_code == 200, resp.json()
    assert (uploads / f"{resp.json()['job_id']}.pptx").exists()


def test_the_api_treats_a_double_extension_by_its_last_suffix(client):
    resp = _upload(client, "a.csv.txt", b"type,value\nip,185.220.101.45\n")
    assert resp.status_code == 200, resp.json()               # .txt: accepted as text
    resp = _upload(client, "a.txt.csv", b"type,value\nip,185.220.101.45\n")
    assert resp.status_code == 200, resp.json()               # .csv: accepted as csv


def _zip_pointing_before_byte_0(path):
    """A valid one-entry OOXML zip whose end record claims the central directory
    sits 1000 bytes further than it does: zipfile then reads the entry's local
    header at a negative offset and seek() raises OSError(EINVAL)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
    data = bytearray(buf.getvalue())
    eocd = data.rfind(b"PK")
    offset_cd = struct.unpack_from("<I", data, eocd + 16)[0]
    struct.pack_into("<I", data, eocd + 16, offset_cd + 1000)
    path.write_bytes(bytes(data))
    return path


def test_a_zip_offset_before_byte_0_is_a_corrupt_file_not_an_oserror(tmp_path):
    # Found by the office_intake fuzzer: OSError [Errno 22] escaped ingest().
    pptx = _zip_pointing_before_byte_0(tmp_path / "bad.pptx")
    with pytest.raises(ValueError, match="unreadable or corrupt pptx file"):
        s1.ingest(str(pptx))



def test_a_bad_compressed_stream_is_a_corrupt_file_not_an_oserror(tmp_path):
    # Found by the office_intake fuzzer: bz2 raises OSError("Invalid data stream"),
    # with no errno, from inside openpyxl's read of [Content_Types].xml.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_BZIP2) as z:
        z.writestr("[Content_Types].xml", "<Types/>" * 50)
    data = bytearray(buf.getvalue())
    start = data.find(b"BZh")                  # the bz2 stream of the one entry
    data[start + 4:start + 40] = b"\x00" * 36
    xlsx = tmp_path / "bad.xlsx"
    xlsx.write_bytes(bytes(data))
    with pytest.raises(ValueError, match="unreadable or corrupt xlsx file"):
        s1.ingest(str(xlsx))

def test_other_oserrors_still_pass_through_the_corrupt_file_wrapper(tmp_path):
    def missing(path):
        raise FileNotFoundError(2, "No such file", str(path))

    with pytest.raises(FileNotFoundError):
        s1._read_corrupt_as_value_error(tmp_path / "x.pptx", missing, "pptx")
