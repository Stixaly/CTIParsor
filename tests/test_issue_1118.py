"""Issue #1118 — when dcterms:created of a Word document is unreadable,
datetime.fromisoformat() raises "Invalid isoformat string: '<the value read
from the file>'".  reference_date_error() copied the exception's message into
the Stage 1 report details, so a value from an untrusted document ended up
in the report (and the UI).

The fix re-raises a sanitized error at the source: the message names the
field and keeps the error type, never the value.  Both a hostile value and a
very long one are checked.
"""
from __future__ import annotations

import zipfile
from xml.sax.saxutils import escape

import pytest

from pipeline import stage1_ingestion as s1

_CORE = ('<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
         'xmlns:dcterms="http://purl.org/dc/terms/">{}</cp:coreProperties>')


def _docx_with_created(tmp_path, created: str):
    path = tmp_path / "r.docx"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("docProps/core.xml",
                    _CORE.format(f"<dcterms:created>{escape(created)}</dcterms:created>"))
    return path


def test_a_hostile_dcterms_created_names_the_field_and_type_without_the_value(tmp_path):
    hostile = '"><script>alert(1)</script>'
    with s1.ingestion_record():
        assert s1.extract_reference_date(str(_docx_with_created(tmp_path, hostile))) is None
        message = s1.reference_date_error()

    assert message is not None
    assert "ValueError" in message            # the error type
    assert "dcterms:created" in message      # the field
    assert hostile not in message
    assert "script" not in message and "alert" not in message
    assert len(message) < 200


def test_a_very_long_dcterms_created_value_is_not_copied(tmp_path):
    long_value = "x" * 10_000          # fromisoformat quotes it in its message
    with s1.ingestion_record():
        assert s1.extract_reference_date(str(_docx_with_created(tmp_path, long_value))) is None
        message = s1.reference_date_error()

    assert message is not None
    assert "ValueError" in message and "dcterms:created" in message
    assert long_value not in message
    assert "xxxx" not in message
    assert len(message) < 200


def test_a_readable_dcterms_created_still_gives_the_date(tmp_path):
    import datetime
    with s1.ingestion_record():
        dt = s1.extract_reference_date(str(_docx_with_created(tmp_path, "2021-06-01T08:00:00Z")))
        assert s1.reference_date_error() is None
    assert dt == datetime.datetime(2021, 6, 1, 8, tzinfo=datetime.timezone.utc)


def test_an_archive_member_name_is_not_copied_into_the_report(tmp_path):
    # Same sink as dcterms:created (#1118): the nested-archive refusal raised by
    # _check_ooxml_size() quotes the member's name, read from the document, and
    # reference_date_error() copies the exception's message into the Stage 1
    # report details.  The name must not travel there.
    hostile = 'evil"><script>alert(1)</script>.zip'
    path = tmp_path / "r.docx"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("docProps/core.xml", _CORE.format(
            "<dcterms:created>2021-06-01T08:00:00Z</dcterms:created>"))
        zf.writestr(hostile, b"PK\x03\x04")

    with s1.ingestion_record():
        assert s1.extract_reference_date(str(path)) is None
        message = s1.reference_date_error()

    assert message is not None
    assert "ValueError" in message
    assert hostile not in message
    assert "script" not in message and "alert" not in message
    assert len(message) < 200


# ── Same class, other carriers: any message that reaches the Stage 1 report
# (reference_date_error / ingestion_notes) or the job's error (what ingest()
# raises) must not quote a value read from the document. ────────────────────

_HOSTILE = 'evil<script>alert(1)</script>'
_CONTENT_TYPES = ('<?xml version="1.0"?><Types '
                  'xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                  '<Default Extension="xml" ContentType="application/xml"/></Types>')
_RELS_FMT = ('<?xml version="1.0"?><Relationships '
             'xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
             '<Relationship Id="rId1" '
             'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
             'Target="{target}"/></Relationships>')


def _docx(tmp_path, name, members):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as zf:
        for member, data in members.items():
            zf.writestr(member, data)
    return path


def test_an_entity_declaration_name_is_not_copied_into_the_report(tmp_path):
    # defusedxml's EntitiesForbidden quotes the entity's name, read from the file.
    core = ('<!DOCTYPE cp [<!ENTITY xxe "payload">]>'
            + _CORE.format("<dcterms:created>&xxe;</dcterms:created>"))
    path = _docx(tmp_path, "e.docx", {"word/document.xml": "<w:document/>",
                                     "docProps/core.xml": core})
    with s1.ingestion_record():
        assert s1.extract_reference_date(str(path)) is None
        message = s1.reference_date_error()

    assert message is not None
    assert "xxe" not in message and "payload" not in message
    assert len(message) < 200


def test_a_relationship_target_is_not_quoted_in_the_ingest_error(tmp_path):
    # archive.open() raises a KeyError that quotes the member name; the name
    # comes from the document's own .rels part.
    target = escape(_HOSTILE + ".xml", {'"': "&quot;"})
    path = _docx(tmp_path, "r.docx", {
        "_rels/.rels": _RELS_FMT.format(target=target),
        "[Content_Types].xml": _CONTENT_TYPES,
    })
    with pytest.raises(ValueError) as excinfo:
        s1.ingest(str(path))
    assert "script" not in str(excinfo.value) and "alert" not in str(excinfo.value)


def test_a_doctype_in_a_hostile_named_part_is_not_quoted_in_the_ingest_error(tmp_path):
    target = escape(_HOSTILE + ".xml", {'"': "&quot;"})
    path = _docx(tmp_path, "d.docx", {
        "_rels/.rels": _RELS_FMT.format(target=target),
        "[Content_Types].xml": _CONTENT_TYPES,
        _HOSTILE + ".xml": '<!DOCTYPE w><w:document xmlns:w="x"/>',
    })
    with pytest.raises(ValueError) as excinfo:
        s1.ingest(str(path))
    assert "script" not in str(excinfo.value) and "alert" not in str(excinfo.value)
