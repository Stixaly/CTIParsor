"""POST /api/upload accepts the office formats (#1025): a real PPTX/XLSX/CSV
passes the extension + MIME checks, and content that contradicts the extension
is refused — with libmagic as on any text file with the `filetype` fallback.
"""
from __future__ import annotations

import io
import zipfile
from unittest.mock import patch

import openpyxl
import pytest
from pptx import Presentation

from api.paths import uploads_dir

_PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
_TEXT = b"APT29 contacted 185.220.101.45 for C2.\n"


def _pptx_bytes() -> bytes:
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "Report"
    slide.placeholders[1].text = "C2 185.220.101.45"
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def _xlsx_bytes() -> bytes:
    wb = openpyxl.Workbook()
    wb.active["A1"] = "ip"
    wb.active["B1"] = "185.220.101.45"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _zip_bytes(member: str = "[Content_Types].xml") -> bytes:
    """A plain zip, not an OOXML container: no word/, xl/ or ppt/ part."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(member, b"<Types/>")
    return buf.getvalue()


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
        temp_db_client.spawn = spawn          # type: ignore[attr-defined]
        yield temp_db_client


@pytest.fixture()
def no_libmagic(monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError("libmagic not found")

    monkeypatch.setattr("api.routes.upload.magic.from_buffer", broken)


def _upload(client, filename: str, content: bytes, **form):
    return client.post("/api/upload", files={"file": (filename, io.BytesIO(content), "application/octet-stream")},
                       data=form)


# ── With libmagic ─────────────────────────────────────────────────────────────

def test_a_real_pptx_is_accepted_and_stored_with_its_suffix(client, uploads):
    content = _pptx_bytes()
    resp = _upload(client, "report.pptx", content)
    assert resp.status_code == 200, resp.json()
    dest = uploads / f"{resp.json()['job_id']}.pptx"
    assert dest.read_bytes() == content
    client.spawn.assert_called_once()


def test_a_real_xlsx_is_accepted(client):
    assert _upload(client, "ioc.xlsx", _xlsx_bytes()).status_code == 200


def test_a_csv_is_accepted(client):
    resp = _upload(client, "ioc.csv", b"type,value\nip,185.220.101.45\n")
    assert resp.status_code == 200, resp.json()


@pytest.mark.parametrize("name", ["report.pptx", "ioc.xlsx"])
def test_text_named_like_an_ooxml_file_is_refused(client, name):
    resp = _upload(client, name, _TEXT)
    assert resp.status_code == 415 and "text/plain" in resp.json()["detail"]


def test_a_plain_zip_named_xlsx_is_refused(client):
    resp = _upload(client, "ioc.xlsx", _zip_bytes())
    assert resp.status_code == 415


def test_a_png_named_csv_is_refused(client):
    resp = _upload(client, "ioc.csv", _PNG)
    assert resp.status_code == 415 and "does not match expected type" in resp.json()["detail"]


# ── Without libmagic: the `filetype` fallback ────────────────────────────────

def test_fallback_accepts_a_real_pptx_and_xlsx(client, no_libmagic):
    assert _upload(client, "report.pptx", _pptx_bytes()).status_code == 200
    assert _upload(client, "ioc.xlsx", _xlsx_bytes()).status_code == 200


def test_fallback_accepts_utf8_csv_and_refuses_non_utf8(client, no_libmagic):
    assert _upload(client, "ioc.csv", b"a,b\n1,2\n").status_code == 200
    resp = _upload(client, "ioc.csv", b"\xff\xfe\x00bad")
    assert resp.status_code == 400 and "not valid UTF-8" in resp.json()["detail"]


def test_fallback_refuses_a_png_named_xlsx(client, no_libmagic):
    resp = _upload(client, "ioc.xlsx", _PNG)
    assert resp.status_code == 415 and "image/png" in resp.json()["detail"]


def test_fallback_refuses_a_plain_zip_named_pptx(client, no_libmagic):
    resp = _upload(client, "report.pptx", _zip_bytes())
    assert resp.status_code == 415 and "application/zip" in resp.json()["detail"]
