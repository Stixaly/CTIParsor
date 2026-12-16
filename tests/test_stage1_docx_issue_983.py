import zipfile

import defusedxml.ElementTree as ET
import docx
import pytest
from docx.enum.section import WD_SECTION_START
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.opc.packuri import PackURI
from docx.opc.part import Part
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls

from pipeline import stage1_ingestion as s1
from pipeline.stage2_extraction import extract_entities

WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
MC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
IOC = "updates.c2-example.net"


def _element(xml):
    head, tail = xml.split(">", 1)
    return parse_xml(f'{head} {nsdecls("w")} xmlns:mc="{MC}">{tail}')


def _save(doc, tmp_path):
    path = tmp_path / "report.docx"
    doc.save(path)
    return path


def _rewrite(path, member, payload):
    with zipfile.ZipFile(path) as source:
        contents = {entry: source.read(entry) for entry in source.namelist()}
    contents[member] = payload
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as target:
        for entry, content in contents.items():
            target.writestr(entry, content)


@pytest.mark.parametrize("kind", ["header", "footer"])
def test_docx_section_story_is_appended_once(tmp_path, kind):
    doc = docx.Document()
    doc.add_paragraph("First section")
    getattr(doc.sections[0], kind).paragraphs[0].text = IOC
    section = doc.add_section(WD_SECTION_START.NEW_PAGE)
    doc.add_paragraph("Second section")
    story = getattr(section, kind)
    story.is_linked_to_previous = False
    story.paragraphs[0].text = IOC  # a distinct part, with identical content
    doc.add_section(WD_SECTION_START.NEW_PAGE)  # linked to previous
    text = s1.ingest(str(_save(doc, tmp_path)))
    assert text == f"First section\nSecond section\n[[DOCX {kind}]]\n{IOC}"
    assert {entity.value for entity in extract_entities(text)} == {IOC}


@pytest.mark.parametrize("kind", ["footnote", "endnote"])
def test_docx_reads_related_notes_not_separators(tmp_path, kind):
    doc = docx.Document()
    doc.add_paragraph("Report body")._p.append(
        _element(f'<w:r><w:{kind}Reference w:id="1"/></w:r>')
    )
    notes = f"""
        <w:{kind}s xmlns:w="{WORD}">
          <w:{kind} w:id="-1" w:type="separator"><w:p><w:r><w:t>HIDDEN</w:t></w:r></w:p></w:{kind}>
          <w:{kind} w:id="1"><w:p><w:r><w:t>{IOC}</w:t></w:r></w:p></w:{kind}>
        </w:{kind}s>
        """.encode()
    part = Part(PackURI(f"/docExtras/{kind}s.xml"),
                f"application/vnd.openxmlformats-officedocument.wordprocessingml.{kind}s+xml",
                notes, doc.part.package)
    doc.part.relate_to(part, getattr(RT, kind.upper() + "S"))
    assert s1.ingest(str(_save(doc, tmp_path))) == f"Report body\n[[DOCX {kind}s]]\n{IOC}"


def test_docx_controls_recover_blocks_and_rows_in_place(tmp_path):
    doc = docx.Document()
    before = doc.add_paragraph("Before")
    before._p.addnext(_element(
        "<w:sdt><w:sdtContent><w:p><w:r><w:t>Inside block</w:t></w:r></w:p>"
        "</w:sdtContent></w:sdt>"
    ))
    table = doc.add_table(rows=1, cols=2)
    table.cell(0, 0).text = "Label"
    table.cell(0, 1).text = IOC
    row = table.rows[0]._tr
    wrapper = _element("<w:sdt><w:sdtContent></w:sdtContent></w:sdt>")
    row.addnext(wrapper)
    wrapper[0].append(row)
    doc.add_paragraph("After")
    assert s1.ingest(str(_save(doc, tmp_path))) == f"Before\nInside block\nLabel | {IOC}\nAfter"


def test_docx_keeps_tracked_insertions_inline_and_excludes_old_text(tmp_path):
    doc = docx.Document()
    p = doc.add_paragraph("Contact updates.")
    for xml in (
        "<w:del><w:r><w:t>removed.example.net</w:t></w:r></w:del>",
        "<w:ins><w:r><w:t>c2-</w:t></w:r></w:ins>",
        "<w:moveFrom><w:r><w:t>old.example.net</w:t></w:r></w:moveFrom>",
        "<w:moveTo><w:r><w:t>example</w:t></w:r></w:moveTo>",
    ):
        p._p.append(_element(xml))
    p.add_run(".net for details.")
    text = s1.ingest(str(_save(doc, tmp_path)))
    assert text == f"Contact {IOC} for details."
    assert {entity.value for entity in extract_entities(text)} == {IOC}


def test_docx_textbox_is_read_once_from_alternate_content(tmp_path):
    doc = docx.Document()
    p = doc.add_paragraph("Body")
    box = f"<w:pict><w:txbxContent><w:p><w:r><w:t>{IOC}</w:t></w:r></w:p></w:txbxContent></w:pict>"
    p._p.append(_element(
        '<w:r><mc:AlternateContent><mc:Choice Requires="w">'
        f"{box}</mc:Choice><mc:Fallback>{box}</mc:Fallback></mc:AlternateContent></w:r>"
    ))
    assert s1.ingest(str(_save(doc, tmp_path))) == f"Body\n{IOC}"


@pytest.mark.parametrize("kind", ["broken", "external"])
def test_docx_bad_header_is_visible_and_body_survives(tmp_path, kind):
    doc = docx.Document()
    doc.add_paragraph("Keep the body")
    section = doc.sections[0]
    section.header.paragraphs[0].text = "Omit the header"
    if kind == "external":
        local = tmp_path / "external.xml"
        local.write_text(f'<w:hdr xmlns:w="{WORD}"><w:p><w:r><w:t>{IOC}</w:t></w:r></w:p></w:hdr>')
        section._sectPr.headerReference_lst[0].rId = doc.part.relate_to(local.as_uri(), RT.HEADER, is_external=True)
    path = _save(doc, tmp_path)
    if kind == "broken":
        _rewrite(path, "word/header1.xml", b"<w:hdr")
    with s1.ingestion_record():
        assert s1.ingest(str(path)) == "Keep the body"
        assert any("header part unreadable" in note for note in s1.ingestion_notes())


# ── Second review (#983, round 2): optional attributes, parts, relationships, rows ──

_RAW_CT = ('<?xml version="1.0" encoding="UTF-8"?>'
           '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
           '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
           '<Default Extension="xml" ContentType="application/xml"/>'
           '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
           'wordprocessingml.document.main+xml"/></Types>')
_RAW_ROOT_RELS = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
                  'relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/'
                  '2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
_REL_TYPE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def _raw_docx(path, document_xml: str, rels: str | None = None, extra: dict | None = None):
    """A DOCX written member by member, so a test controls every XML part."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", _RAW_CT)
        archive.writestr("_rels/.rels", _RAW_ROOT_RELS)
        archive.writestr("word/document.xml", document_xml)
        if rels is not None:
            archive.writestr("word/_rels/document.xml.rels",
                             '<?xml version="1.0" encoding="UTF-8"?>'
                             '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                             + rels + "</Relationships>")
        for name, data in (extra or {}).items():
            archive.writestr(name, data)
    return path


def _raw_body(body: str, sect: str = "") -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{WORD}" '
            f'xmlns:r="{_REL_TYPE}"><w:body>{body}{sect}</w:body></w:document>')


def _raw_para(text: str) -> str:
    return f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"


def _raw_row(cells: list[str], props: str = "") -> str:
    return "<w:tr>" + (f"<w:trPr>{props}</w:trPr>" if props else "") + "".join(
        f"<w:tc><w:tcPr/>{_raw_para(text)}</w:tc>" for text in cells) + "</w:tr>"


def _raw_table(rows: list[str]) -> str:
    return "<w:tbl><w:tblPr/>" + "".join(rows) + "</w:tbl>"


@pytest.mark.parametrize("grid", ['<w:gridBefore/>', '<w:gridBefore w:val="x"/>', '<w:gridBefore w:val="-1"/>',
                                  '<w:gridBefore w:val="1000000000000"/>'],
                         ids=["without_val", "non_numeric", "negative", "absurd"])
def test_bad_grid_before_does_not_lose_the_document(tmp_path, grid):
    """A malformed optional attribute refuses the whole DOCX on HEAD (KeyError, int())."""
    row = _raw_row(["IOC_A", "IOC_B"], props=grid)
    path = _raw_docx(tmp_path / "gb.docx", _raw_body(_raw_table([row])))
    text = s1.ingest(str(path))
    assert "IOC_A" in text and "IOC_B" in text


@pytest.mark.parametrize("span", ['<w:gridSpan/>', '<w:gridSpan w:val="x"/>', '<w:gridSpan w:val="-2"/>',
                                  '<w:gridSpan w:val="1000000000000"/>'],
                         ids=["without_val", "non_numeric", "negative", "absurd"])
def test_bad_grid_span_does_not_lose_the_document(tmp_path, span):
    row = (f'<w:tr><w:tc><w:tcPr>{span}</w:tcPr>{_raw_para("IOC_A")}</w:tc>'
           f'<w:tc><w:tcPr/>{_raw_para("IOC_B")}</w:tc></w:tr>')
    path = _raw_docx(tmp_path / "gs.docx", _raw_body(_raw_table([row])))
    text = s1.ingest(str(path))
    assert "IOC_A" in text and "IOC_B" in text


def test_a_part_referenced_by_three_kinds_is_parsed_once(tmp_path, monkeypatch):
    big = (f'<?xml version="1.0"?><w:hdr xmlns:w="{WORD}">'
           + _raw_para("SHARED " + "x" * (2 * 2**20)) + "</w:hdr>")
    sect = ('<w:sectPr><w:headerReference w:type="default" r:id="rH"/>'
            '<w:footerReference w:type="default" r:id="rF"/></w:sectPr>')
    rels = ('<Relationship Id="rH" Type="%s/header" Target="big.xml"/>'
            '<Relationship Id="rF" Type="%s/footer" Target="big.xml"/>'
            '<Relationship Id="rN" Type="%s/footnotes" Target="big.xml"/>') % (_REL_TYPE, _REL_TYPE, _REL_TYPE)
    path = _raw_docx(tmp_path / "shared.docx", _raw_body(_raw_para("BODY"), sect), rels=rels,
                     extra={"word/big.xml": big})
    calls: list[str] = []
    original = s1._docx_xml

    def counting(archive, member):
        calls.append(member)
        return original(archive, member)

    monkeypatch.setattr(s1, "_docx_xml", counting)
    s1.ingest(str(path))
    assert calls.count("word/big.xml") <= 1, calls


def test_unresolvable_parts_are_noted_once_with_a_count(tmp_path):
    """2,000 dangling references gave 2,000 identical notes: one note per distinct message."""
    sects = "".join(f'<w:p><w:pPr><w:sectPr><w:headerReference w:type="default" r:id="r{i}"/>'
                    f'</w:sectPr></w:pPr></w:p>' for i in range(2000))
    rels = "".join(f'<Relationship Id="r{i}" Type="{_REL_TYPE}/header" Target="missing{i}.xml"/>'
                   for i in range(2000))
    path = _raw_docx(tmp_path / "dangling.docx", _raw_body(sects + _raw_para("BODY")), rels=rels)
    with s1.ingestion_record():
        text = s1.ingest(str(path))
        notes = s1.ingestion_notes()
    assert "BODY" in text
    assert len(notes) == len(set(notes)) and len(notes) == 1, notes
    assert "2000" in notes[0], notes


def test_relationships_beyond_the_bound_are_not_read_and_are_noted(tmp_path, monkeypatch):
    monkeypatch.setattr(s1, "_MAX_DOCX_RELATIONSHIPS", 5)
    rels = "".join(f'<Relationship Id="x{i}" Type="{_REL_TYPE}/hyperlink" Target="https://e.example/{i}" '
                   f'TargetMode="External"/>' for i in range(20))
    rels += f'<Relationship Id="rH" Type="{_REL_TYPE}/header" Target="header_late.xml"/>'
    sect = '<w:sectPr><w:headerReference w:type="default" r:id="rH"/></w:sectPr>'
    path = _raw_docx(tmp_path / "bound.docx", _raw_body(_raw_para("BODY"), sect), rels=rels,
                     extra={"word/header_late.xml": f'<w:hdr xmlns:w="{WORD}">{_raw_para("LATE_HEADER")}</w:hdr>'})
    with s1.ingestion_record():
        text = s1.ingest(str(path))
        notes = s1.ingestion_notes()
    assert "BODY" in text and "LATE_HEADER" not in text
    assert any("relationships beyond 5" in note for note in notes), notes


def test_a_few_relationships_are_all_read_under_the_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(s1, "_MAX_DOCX_RELATIONSHIPS", 5)
    rels = f'<Relationship Id="rH" Type="{_REL_TYPE}/header" Target="header1.xml"/>'
    sect = '<w:sectPr><w:headerReference w:type="default" r:id="rH"/></w:sectPr>'
    path = _raw_docx(tmp_path / "few.docx", _raw_body(_raw_para("BODY"), sect), rels=rels,
                     extra={"word/header1.xml": f'<w:hdr xmlns:w="{WORD}">{_raw_para("HEADER")}</w:hdr>'})
    with s1.ingestion_record():
        assert s1.ingest(str(path)) == "BODY\n[[DOCX header]]\nHEADER"
        assert s1.ingestion_notes() == []


def test_a_300000_relationship_part_stays_cheap(tmp_path):
    """Measured on HEAD: 300,000 relationships = 2.7 s and 188 MB peak; the bound reads 10,000."""
    import time
    import tracemalloc
    rels = "".join(f'<Relationship Id="h{i}" Type="{_REL_TYPE}/hyperlink" Target="https://ioc{i}.example/" '
                   f'TargetMode="External"/>' for i in range(300_000))
    path = _raw_docx(tmp_path / "many.docx", _raw_body(_raw_para("BODY")), rels=rels)
    tracemalloc.start()
    started = time.perf_counter()
    try:
        text = s1.ingest(str(path))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert "BODY" in text
    assert time.perf_counter() - started < 10
    assert peak < 32 * 2**20, f"peak {peak / 2**20:.0f} MB"


@pytest.mark.parametrize("kind", ["main", "header"])
def test_a_doctype_refuses_the_main_document_and_skips_an_optional_part(tmp_path, kind):
    dtd = '<!DOCTYPE w:document [<!ENTITY e "IOC">]>'
    if kind == "main":
        xml = (f'<?xml version="1.0"?>{dtd}<w:document xmlns:w="{WORD}"><w:body>'
               f'{_raw_para("BODY &e;")}</w:body></w:document>')
        path = _raw_docx(tmp_path / "dtd.docx", xml)
    else:
        sect = '<w:sectPr><w:headerReference w:type="default" r:id="rH"/></w:sectPr>'
        rels = f'<Relationship Id="rH" Type="{_REL_TYPE}/header" Target="header1.xml"/>'
        header = (f'<?xml version="1.0"?>{dtd}<w:hdr xmlns:w="{WORD}">'
                  f'{_raw_para("&e;")}</w:hdr>')
        path = _raw_docx(tmp_path / "dtd.docx", _raw_body(_raw_para("BODY"), sect), rels=rels,
                         extra={"word/header1.xml": header})
    if kind == "main":
        with pytest.raises(ValueError):
            s1.ingest(str(path))
        return
    with s1.ingestion_record():
        assert s1.ingest(str(path)) == "BODY"
        assert s1.ingestion_notes() == ["DOCX header part unreadable: DocxDoctype"]


def test_a_row_marked_deleted_is_not_read(tmp_path):
    deleted = '<w:del w:id="1" w:author="a" w:date="2026-01-01T00:00:00Z"/>'
    body = _raw_table([_raw_row(["DELETED_ROW"], props=deleted), _raw_row(["KEPT_ROW"])])
    text = s1.ingest(str(_raw_docx(tmp_path / "delrow.docx", _raw_body(body))))
    assert "KEPT_ROW" in text and "DELETED_ROW" not in text


def test_a_row_marked_inserted_is_read(tmp_path):
    inserted = '<w:ins w:id="2" w:author="a" w:date="2026-01-01T00:00:00Z"/>'
    body = _raw_table([_raw_row(["INSERTED_ROW"], props=inserted)])
    text = s1.ingest(str(_raw_docx(tmp_path / "insrow.docx", _raw_body(body))))
    assert "INSERTED_ROW" in text


@pytest.mark.parametrize("volume", [1, 10_000])
def test_docx_depth_limit_does_not_limit_document_volume(tmp_path, volume):
    doc = docx.Document()
    p = "<w:p><w:r><w:t>{}</w:t></w:r></w:p>"
    wrapper = "<w:sdt><w:sdtContent>"
    end = "</w:sdtContent></w:sdt>"
    ordinary = wrapper * 8 + p.format("Recovered") * volume + end * 8
    deep = wrapper * 200 + p.format("Too deep") + end * 200
    path = _save(doc, tmp_path)
    _rewrite(path, "word/document.xml", (
        f'<w:document xmlns:w="{WORD}"><w:body>{ordinary}{deep}'
        f'{p.format("After")}</w:body></w:document>'
    ).encode())
    with s1.ingestion_record():
        assert s1.ingest(str(path)).splitlines() == ["Recovered"] * volume + ["After"]
        assert s1.ingestion_notes() == ["DOCX body nesting limit reached (32)"]


@pytest.mark.parametrize("wrapper", ["fldSimple", "smartTag"])
def test_docx_field_and_smart_tag_text_is_read_in_place(tmp_path, wrapper):
    doc = docx.Document()
    p = doc.add_paragraph("See ")
    attributes = 'w:instr=" HYPERLINK "' if wrapper == "fldSimple" else 'w:uri="urn:x" w:element="place"'
    p._p.append(_element(f'<w:{wrapper} {attributes}><w:r><w:t>{IOC}</w:t></w:r></w:{wrapper}>'))
    assert s1.ingest(str(_save(doc, tmp_path))) == f"See {IOC}"


def test_docx_body_level_custom_xml_block_is_read_in_place(tmp_path):
    doc = docx.Document()
    doc.add_paragraph("Before")
    doc.element.body.insert(1, _element(
        '<w:customXml w:uri="urn:x" w:element="e"><w:p><w:r><w:t>' + IOC + '</w:t></w:r></w:p></w:customXml>'))
    doc.add_paragraph("After")
    assert s1.ingest(str(_save(doc, tmp_path))) == f"Before\n{IOC}\nAfter"


def test_docx_in_strict_ooxml_is_refused_with_a_clear_error(tmp_path):
    doc = docx.Document()
    doc.add_paragraph("Strict body")
    path = _save(doc, tmp_path)
    with zipfile.ZipFile(path) as source:
        rels = source.read("_rels/.rels").replace(
            b"http://schemas.openxmlformats.org/officeDocument/2006/relationships",
            b"http://purl.oclc.org/ooxml/officeDocument/relationships")
        document = source.read("word/document.xml").replace(
            b"http://schemas.openxmlformats.org/wordprocessingml/2006/main",
            b"http://purl.oclc.org/ooxml/wordprocessingml/main")
    _rewrite(path, "_rels/.rels", rels)
    _rewrite(path, "word/document.xml", document)
    with pytest.raises(ValueError, match="strict OOXML"):
        s1.ingest(str(path))


def test_a_relationship_nested_in_another_element_is_ignored_not_fatal(tmp_path):
    nested = '<wrap><Relationship Id="rX" Type="x" Target="y"/></wrap>'
    path = _raw_docx(tmp_path / "nested.docx", _raw_body(_raw_para("BODY")), rels=nested)
    with s1.ingestion_record():
        assert s1.ingest(str(path)) == "BODY"
        assert s1.ingestion_notes() == []


@pytest.mark.parametrize("starts_in_deleted_row", [False, True])
def test_a_merge_crosses_a_deleted_row_but_does_not_start_in_it(starts_in_deleted_row):
    def cell(text, merge):
        return (f'<w:tc><w:tcPr><w:vMerge w:val="{merge}"/></w:tcPr>'
                f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:tc>")

    def row(first, second, deleted=False):
        mark = '<w:trPr><w:del w:id="1" w:author="a"/></w:trPr>' if deleted else ""
        return f"<w:tr>{mark}{first}<w:tc><w:p><w:r><w:t>{second}</w:t></w:r></w:p></w:tc></w:tr>"

    middle = cell("GONE", "restart" if starts_in_deleted_row else "continue")
    table = ET.fromstring(f'<w:tbl xmlns:w="{WORD}">' + row(cell("A", "restart"), "B") + row(middle, "C", deleted=True)
                          + row(cell("", "continue"), "D") + "</w:tbl>")
    assert list(s1._DocxStory("body").table(table, 0)) == ["A | B", " | D" if starts_in_deleted_row else "A | D"]
