"""Opening the review or the graph does not read or send the whole bundle (#1405).

The stored bundle holds the source file twice in base64.  The routes that only ask
whether a bundle exists let PostgreSQL answer, and `attachments=omit` serves the
bundle without those bytes.
"""
from __future__ import annotations

import base64
import json

import psycopg
import pytest

from pipeline.bundle_export import omit_attachments

_SOURCE = b"%PDF-1.7 " + bytes(range(256)) * 400          # 102 409 bytes: padded base64
_B64 = base64.b64encode(_SOURCE).decode()
_BUNDLE = {"type": "bundle", "id": "bundle--1", "objects": [
    {"type": "artifact", "id": "artifact--1", "mime_type": "application/pdf", "payload_bin": _B64,
     "hashes": {"SHA-256": "ab"}},
    {"type": "report", "id": "report--1", "name": "R", "object_refs": ["malware--1"],
     "x_opencti_files": [{"name": "r.pdf", "mime_type": "application/pdf", "data": _B64}]},
    {"type": "malware", "id": "malware--1", "name": "SUNBURST"},
]}


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()


@pytest.fixture()
def add_job(temp_db):
    def add(bundle: str | None, **cols) -> None:
        ts = temp_db.now_iso()
        fields = {"id": "j1", "original_filename": "r.pdf", "status": "for_review", "created_at": ts,
                  "updated_at": ts, "bundle_json": bundle, "bundle_validation": "validated",
                  "bundle_build_json": '{"export_mode": "all"}', "bundle_ledger_json": '{"entities": []}', **cols}
        with temp_db.get_conn() as conn:
            conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                         tuple(fields.values()))
            conn.commit()
    return add


@pytest.fixture()
def read_from_sql(monkeypatch):
    """The longest text PostgreSQL returned to the process, as a list of lengths."""
    lengths: list[int] = []
    fetchone, fetchall = psycopg.Cursor.fetchone, psycopg.Cursor.fetchall

    def note(row):
        values = row.values() if isinstance(row, dict) else (row or ())
        lengths.extend(len(v) for v in values if isinstance(v, str))
        return row

    monkeypatch.setattr(psycopg.Cursor, "fetchone", lambda self: note(fetchone(self)))
    monkeypatch.setattr(psycopg.Cursor, "fetchall", lambda self: [note(r) for r in fetchall(self)])
    return lengths


def _get(client, path: str = "/bundle", **kw):
    return client.get(f"/api/jobs/j1{path}", **kw)


def test_the_page_opens_without_reading_the_bundle(temp_db_client, add_job, read_from_sql):
    add_job(json.dumps(_BUNDLE))
    for path in ("", "/bundle/meta", "/bundle/ledger", "/bundle/status"):
        read_from_sql.clear()
        assert _get(temp_db_client, path).status_code == 200, path
        assert max(read_from_sql, default=0) < 10_000, path
    # The probe does see the bundle where it is read.
    read_from_sql.clear()
    _get(temp_db_client)
    assert max(read_from_sql) > 2 * len(_B64)


def test_a_status_change_does_not_read_the_bundle(temp_db_client, add_job, read_from_sql):
    add_job(json.dumps(_BUNDLE))
    assert temp_db_client.patch("/api/jobs/j1", json={"status": "completed"}).status_code == 200
    assert max(read_from_sql, default=0) < 10_000


@pytest.mark.parametrize("bundle", [None, ""])
def test_a_missing_or_empty_bundle_is_still_no_bundle(temp_db_client, add_job, bundle):
    add_job(bundle)
    assert _get(temp_db_client, "/bundle/meta").json()["validation"] == "unknown"
    assert _get(temp_db_client, "/bundle/ledger").json()["detail"] == "Bundle not yet available"
    for query in ("", "?attachments=omit"):
        assert _get(temp_db_client, f"/bundle{query}").status_code == 404
    # "completed" refuses a bundle that was never built, not one stored empty: as before.
    changed = temp_db_client.patch("/api/jobs/j1", json={"status": "completed"})
    assert changed.status_code == (409 if bundle is None else 200)


def test_omit_gives_the_same_bundle_with_sizes_for_bytes(temp_db_client, add_job):
    add_job(json.dumps(_BUNDLE))
    full, slim = _get(temp_db_client), _get(temp_db_client, "/bundle?attachments=omit")
    assert _B64 in full.text and _B64[:100] not in slim.text
    expected = full.json()
    del expected["objects"][0]["payload_bin"], expected["objects"][1]["x_opencti_files"][0]["data"]
    expected["objects"][0]["x_ctiparsor_size_bytes"] = len(_SOURCE)
    expected["objects"][1]["x_opencti_files"][0]["x_ctiparsor_size_bytes"] = len(_SOURCE)
    assert slim.json() == expected
    for header in ("x-bundle-validation", "x-export-mode", "cache-control"):
        assert slim.headers[header] == full.headers[header]


def test_the_full_bundle_is_the_default(temp_db_client, add_job):
    add_job(json.dumps(_BUNDLE))
    assert _get(temp_db_client).content == _get(temp_db_client, "/bundle?attachments=include").content
    full = _get(temp_db_client)
    assert full.json()["objects"][0] == _BUNDLE["objects"][0]
    assert "x_ctiparsor_size_bytes" not in full.text
    assert _get(temp_db_client, "/bundle?attachments=no").status_code == 422


def test_the_tag_of_one_form_never_vouches_for_the_other(temp_db_client, add_job):
    add_job(json.dumps(_BUNDLE))
    full = _get(temp_db_client).headers["etag"]
    slim = _get(temp_db_client, "/bundle?attachments=omit").headers["etag"]
    assert full != slim

    def status(query: str, tag: str) -> int:
        return _get(temp_db_client, f"/bundle{query}", headers={"If-None-Match": tag}).status_code

    assert (status("", full), status("?attachments=omit", slim)) == (304, 304)
    assert (status("", slim), status("?attachments=omit", full)) == (200, 200)


def test_the_other_export_has_that_form_too(temp_db_client, add_job, monkeypatch):
    import api.routes.jobs as jobs
    add_job(json.dumps(_BUNDLE))
    monkeypatch.setattr(jobs, "build_export_bundle", lambda job_id, mode: {
        "bundle_json": json.dumps(_BUNDLE), "ledger_json": "{}", "validation": "validated"})
    slim = _get(temp_db_client, "/bundle?mode=human_only&attachments=omit")
    assert slim.json()["objects"][0]["x_ctiparsor_size_bytes"] == len(_SOURCE)
    assert slim.headers["x-export-mode"] == "human_only" and "etag" not in slim.headers


def test_a_bundle_refused_since_is_a_409_not_a_304(temp_db, temp_db_client, add_job):
    add_job(json.dumps(_BUNDLE))
    tag = _get(temp_db_client, "/bundle?attachments=omit").headers["etag"]
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_validation='invalid' WHERE id='j1'")
        conn.commit()
    refused = _get(temp_db_client, "/bundle?attachments=omit", headers={"If-None-Match": tag})
    assert refused.status_code == 409


def test_a_refused_bundle_is_refused_without_its_attachments_too(temp_db_client, add_job):
    add_job(json.dumps(_BUNDLE), bundle_validation="invalid", bundle_validation_errors='["bad id"]')
    slim = _get(temp_db_client, "/bundle?attachments=omit")
    assert slim.status_code == 409
    assert slim.json() == _get(temp_db_client).json()


@pytest.mark.parametrize("raw", [b"", b"a", b"ab", b"abc", b"abcd"])
def test_the_size_is_the_files_own(raw):
    doc = {"objects": [{"type": "artifact", "payload_bin": base64.b64encode(raw).decode()}]}
    assert omit_attachments(doc)["objects"][0] == {"type": "artifact", "x_ctiparsor_size_bytes": len(raw)}


def test_the_size_ignores_the_line_breaks_of_wrapped_base64():
    raw = bytes(200)
    doc = {"objects": [{"payload_bin": base64.encodebytes(raw).decode()}]}
    assert omit_attachments(doc)["objects"] == [{"x_ctiparsor_size_bytes": 200}]


@pytest.mark.parametrize("doc", [
    {}, {"objects": None}, {"objects": ["x", None]},
    {"objects": [{"payload_bin": 3, "x_opencti_files": {"data": "a"}}, {"x_opencti_files": ["a", {"data": None}]}]},
])
def test_a_malformed_bundle_is_left_as_it_is(doc):
    assert omit_attachments(json.loads(json.dumps(doc))) == doc
