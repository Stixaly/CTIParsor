"""Issue #1249 — the coverage export ZIP must be streamed, not buffered whole in
RAM, and a rule `format` must be sanitized before it lands in a zip entry path.

Three defects, one module (api/routes/coverage.py):
- `_zip_export` built the whole archive in a `io.BytesIO` and copied it with
  `buf.getvalue()` before sending (a real report measures 18,196 rules /
  268 MB — see the `export_facets` docstring);
- `fmt` came raw from the `detection_rules.format` column (TEXT, no CHECK,
  api/migrations/v0005_rule_store.py) into `rules/{fmt}/...`: a row written
  with `format='../x'` produces the zip entry `rules/../x/...` (zip-slip);
- the response was a plain in-memory `Response`, never a stream.

The client-side half (error message surfaced, GET link guarded) is covered by
frontend/src/components/coverage/CoverageExportPanel.issue1249.test.tsx.
"""
import asyncio
import inspect
import io
import os
import tracemalloc
import zipfile
from uuid import uuid4

import pytest
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient


@pytest.fixture
def client(temp_db):
    """TestClient on the isolated temp schema (same shape as test_export_filters)."""
    from api.main import app
    with TestClient(app) as c:
        yield c


def _seed_job(db, job_id: str, rules: list[tuple], link_techniques: bool = True) -> None:
    """One job with an accepted technique T1059, plus rules.

    `rules` entries are (rid, format, corpus, title, raw). With
    `link_techniques=False` the rules get no rule_techniques row, so they sit
    outside the report's coverage and reach the export only as *promoted*
    rules through the POST route.
    """
    conn = db.get_conn()
    rconn = db.get_rule_conn()
    ts = db.now_iso()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES (?,?,?,?,?)",
        (job_id, "report.pdf", "reviewing", ts, ts),
    )
    conn.execute(
        "INSERT INTO entities (id,job_id,value,entity_type,mitre_id,accepted,source) "
        "VALUES (?,?,?,?,?,?,?)",
        (str(uuid4()), job_id, "T1059", "technique", "T1059", 1, "llm"),
    )
    for rid, fmt, corpus, title, raw in rules:
        rconn.execute(
            "INSERT INTO detection_rules "
            "(id, corpus, native_key, title, license, source_ref, raw, format, severity, is_canonical) "
            "VALUES (?,?,?,?,?,?,?,?,?,1)",
            (rid, corpus, f"key_{rid}", title, "MIT", f"src_{rid}", raw, fmt, "high"),
        )
        if link_techniques:
            rconn.execute(
                "INSERT INTO rule_techniques (rule_id, technique_id) VALUES (?,?)",
                (rid, "T1059"),
            )
    conn.commit()
    rconn.commit()


def _zip_names(resp) -> list[str]:
    assert resp.status_code == 200, resp.text
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        return zf.namelist()


def _assert_no_dotdot(names: list[str]) -> None:
    for name in names:
        assert ".." not in name.split("/"), f"zip-slip path segment in {name!r}"


# ── format sanitization (zip-slip) ───────────────────────────────────────────

def test_get_export_sanitizes_dotdot_format_in_zip_paths(client, temp_db):
    """A rule stored with format='../x' must land in rules/x/, never in rules/../x/."""
    job_id = "j1249_slip_get"
    _seed_job(temp_db, job_id, [
        ("evil", "../x", "corpus-a", "Evil Rule", "raw-evil"),
        ("evil2", "../../etc", "corpus-a", "Evil Rule 2", "raw-evil2"),
        ("ok", "sigma", "corpus-a", "Good Rule", "raw-ok"),
    ])
    names = _zip_names(client.get(f"/api/jobs/{job_id}/detections/export"))
    _assert_no_dotdot(names)
    rule_entries = [n for n in names if n.startswith("rules/")]
    # _safe_slug('../x') == 'x', _safe_slug('../../etc') == 'etc'
    assert any(n.startswith("rules/x/") for n in rule_entries), rule_entries
    assert any(n.startswith("rules/etc/") for n in rule_entries), rule_entries
    assert any(n.startswith("rules/sigma/") for n in rule_entries), rule_entries


def test_post_export_sanitizes_promoted_rule_format(client, temp_db):
    """Same guard on the POST route: a promoted rule (outside the report's
    coverage) with a hostile format must not escape the rules/ directory."""
    job_id = "j1249_slip_post"
    # No rule linked to the technique: the requested id reaches the archive
    # only through the promoted-rules path.
    _seed_job(temp_db, job_id, [
        ("prom", "../x", "corpus-p", "Promoted Rule", "raw-prom"),
    ], link_techniques=False)
    names = _zip_names(client.post(
        f"/api/jobs/{job_id}/detections/export", json={"rule_ids": ["prom"]},
    ))
    _assert_no_dotdot(names)
    rule_entries = [n for n in names if n.startswith("rules/")]
    assert any(n.startswith("rules/x/") for n in rule_entries), rule_entries


# ── streaming / memory ceiling ────────────────────────────────────────────────

def _read_all(resp) -> bytes:
    """Consume a response body. Starlette wraps a sync generator in an async
    one (`iterate_in_threadpool`), a plain Response already holds its body."""
    it = getattr(resp, "body_iterator", None)
    if it is None:
        return resp.body
    if hasattr(it, "__aiter__"):
        async def _aconsume() -> bytes:
            chunks = []
            async for chunk in it:
                chunks.append(chunk)
            return b"".join(chunks)
        return asyncio.run(_aconsume())
    return b"".join(it)


def _drain(resp) -> None:
    """Consume a response body chunk by chunk WITHOUT keeping it (joining the
    chunks would itself allocate the whole archive — the very thing measured)."""
    it = getattr(resp, "body_iterator", None)
    if it is None:
        _ = resp.body
        return
    if hasattr(it, "__aiter__"):
        async def _aconsume() -> None:
            async for _chunk in it:
                pass
        asyncio.run(_aconsume())
    else:
        for _chunk in it:
            pass


def test_zip_export_is_streamed_not_buffered(client, temp_db, monkeypatch):
    """The archive must not be assembled in RAM: no getvalue(), a streaming
    response, and a peak allocation far below the archive size even when the
    spool is forced to roll to disk immediately."""
    from api.routes import coverage

    job_id = "j1249_stream"
    # 500 rules x 8 KB of hex (incompressible enough): ~4 MB of raw bodies.
    _seed_job(temp_db, job_id, [
        (f"r{i}", "sigma", "corpus-big", f"Rule {i}", os.urandom(4096).hex())
        for i in range(500)
    ])

    # On the unfixed code this attribute does not exist; raising=False keeps the
    # failure on the assertions below (getvalue / peak), not on the patch.
    monkeypatch.setattr(coverage, "_ZIP_SPOOL_MAX_BYTES", 1, raising=False)

    with temp_db.get_conn() as jobs_conn:
        all_rules = coverage._load_rules(temp_db.get_rule_conn(), jobs_conn, job_id)
    assert len(all_rules) == 500
    raw_total = sum(len((r["raw"] or "").encode("utf-8")) for r in all_rules)
    assert raw_total > 1_000_000  # sanity: the export really is multi-MB

    filters_meta = {"format": [], "corpus": [], "license": [], "severity": []}

    # 1. No full in-memory copy of the archive in the builder's source.
    builder_src = inspect.getsource(coverage._zip_export)
    assert ".getvalue(" not in builder_src and "BytesIO" not in builder_src, (
        "_zip_export still buffers the whole ZIP in memory (#1249)"
    )

    # 2. The response is a stream, and consuming it keeps the peak allocation
    #    far below the archive size (spool rolled to disk thanks to the patch).
    tracemalloc.start()
    tracemalloc.reset_peak()  # a previous test may have started tracing already
    resp = coverage._zip_export(job_id, "report.pdf", all_rules, all_rules, filters_meta)
    assert isinstance(resp, StreamingResponse), (
        f"_zip_export must return a StreamingResponse, got {type(resp).__name__} (#1249)"
    )
    _drain(resp)
    _peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert _peak < raw_total // 2, (
        f"peak allocation {_peak} bytes for a {raw_total}-byte export: "
        "the ZIP is buffered in memory (#1249)"
    )

    # 3. The streamed archive is still a valid ZIP with every rule in it.
    resp2 = coverage._zip_export(job_id, "report.pdf", all_rules, all_rules, filters_meta)
    body = _read_all(resp2)
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        entries = [n for n in zf.namelist() if n.startswith("rules/")]
        assert len(entries) == 500
        assert "MANIFEST.json" in zf.namelist()
        assert "README.txt" in zf.namelist()


def test_get_export_route_streams_a_valid_zip_end_to_end(client, temp_db):
    """End-to-end guard through the ASGI stack: the GET export answers 200 with
    a complete, valid ZIP (content checks; passes before and after the fix)."""
    job_id = "j1249_e2e"
    _seed_job(temp_db, job_id, [
        ("a", "sigma", "c1", "Rule A", "raw-a"),
        ("b", "suricata", "c2", "Rule B", "raw-b"),
        ("c", "yara", "c1", "Rule C", "raw-c"),
    ])
    names = _zip_names(client.get(f"/api/jobs/{job_id}/detections/export"))
    _assert_no_dotdot(names)
    entries = [n for n in names if n.startswith("rules/")]
    assert len(entries) == 3
    assert "MANIFEST.json" in names and "README.txt" in names
    assert any("/sigma/" in n and n.endswith(".yml") for n in entries)
    assert any("/suricata/" in n and n.endswith(".rules") for n in entries)
    assert any("/yara/" in n and n.endswith(".yar") for n in entries)
