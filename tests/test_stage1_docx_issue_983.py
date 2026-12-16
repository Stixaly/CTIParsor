import zipfile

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


@pytest.mark.parametrize("kind", ["broken", "entity", "external"])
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
    elif kind == "entity":
        _rewrite(path, "word/header1.xml", (
            f'<!DOCTYPE w:hdr [<!ENTITY x "{IOC}">]>'
            f'<w:hdr xmlns:w="{WORD}"><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:hdr>'
        ).encode())
    with s1.ingestion_record():
        assert s1.ingest(str(path)) == "Keep the body"
        assert any("header part unreadable" in note for note in s1.ingestion_notes())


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
