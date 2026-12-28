"""Issue #1275 — seven small confirmed defects (P3): one unit test per code item.

1. ``pipeline/detection/artifacts._contains`` used plain substring matching for
   ``name`` observables; it must match whole-word/CamelCase like
   ``relevance._name_pattern``/``_names`` (#1004).
2. ``pipeline/detection/builder`` passed ``corpus.get("license", "unknown")`` —
   a registry entry with ``license: null`` yields None and crashes the rule
   build; it must fall back to "unknown".
3. ``api/routes/progress`` terminal-status fallback omitted "cancelled", so a
   reconnect on a cancelled job stayed open until the 45-minute ceiling.
4. ``api/routes/upload`` answered HTTP 500 to a 0-byte upload; it must be 400.
5. ``main.py --push-taxii`` exited 0 and hid ``failure_count`` when the TAXII
   server reported failures; it must print it and exit non-zero.
6. ``frontend/src/App.tsx`` route ``/graph/:jobId`` was not keyed by jobId and
   ``useDebouncedFinalize``'s cleanup did not reset ``timer.current``.

Item 7 (SECURITY.md:348 says "NVD lookup of Stage 2f" where the code queries
CIRCL) is a documentation fix, verified by re-reading SECURITY.md.
"""
from __future__ import annotations

import asyncio
import io
import json
import re
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


# ── Item 1: artifacts._contains — whole-word/CamelCase for names (#1004) ──

def test_contains_name_matches_whole_word_not_substring_issue_1275():
    from pipeline.detection.artifacts import _contains

    def contains(obs_class: str, needle: str, text: str, raw: str = "") -> bool:
        try:
            return _contains(obs_class, needle, text, raw)
        except TypeError:  # base signature has no `raw` parameter
            return _contains(obs_class, needle, text)

    # A substring is NOT a name match: "play" inside "display", "rats" inside "Molerats".
    assert contains("name", "play", "display", "display") is False
    assert contains("name", "rats", "molerats", "Molerats") is False
    # A whole word is.
    assert contains("name", "play", "a play book", "A Play book") is True
    # A digit glued after the name is a version ("Remcos3"), not another word.
    assert contains("name", "remcos", "remcos3", "Remcos3") is True
    # A case change in the raw text is a word boundary (CamelCase: ApolloRemcos).
    assert contains("name", "remcos", "apolloremcos", "ApolloRemcos") is True
    # Multi-word names match across the glue authors write: "Cobalt-Strike".
    assert contains("name", "cobalt strike", "uses cobalt-strike beacon",
                    "uses Cobalt-Strike beacon") is True
    # A CVE id still matches as a whole id; separators may be underscores (#902).
    assert contains("cve", "cve-2024-1234", "cve-2024-12345") is False
    assert contains("cve", "cve-2024-1234", "cve_2024_1234") is True


# ── Item 2: builder — license: null must fall back to "unknown" ───────────

def _sigma_rule(title: str, rule_id: str) -> str:
    return (
        f"title: {title}\n"
        f"id: {rule_id}\n"
        "logsource: {product: windows}\n"
        "detection:\n"
        f"  selection: {{Image: {title}-marker}}\n"
        "  condition: selection\n"
    )


def test_rebuild_store_license_null_still_builds_rules_as_unknown_issue_1275(temp_db, tmp_path):
    from pipeline.detection.builder import rebuild_store

    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "a.yml").write_text(
        _sigma_rule("demo", "11111111-0000-0000-0000-000000000001"), encoding="utf-8"
    )
    clone2 = tmp_path / "clone2"
    clone2.mkdir()
    (clone2 / "b.yml").write_text(
        _sigma_rule("demo2", "11111111-0000-0000-0000-000000000002"), encoding="utf-8"
    )
    config = tmp_path / "detection_corpora.yaml"
    config.write_text(
        "corpora:\n"
        "  - name: demo\n"
        "    adapter: sigma\n"
        f"    path: {clone.as_posix()}\n"
        "    license: null\n"          # YAML null -> None must not reach DetectionRule
        "    enabled: true\n"
        "  - name: demo2\n"
        "    adapter: sigma\n"
        f"    path: {clone2.as_posix()}\n"
        "    license: ''\n"            # empty string is just as unusable as None
        "    enabled: true\n",
        encoding="utf-8",
    )

    temp_db.get_conn()
    conn = temp_db.get_rule_conn()
    summary = rebuild_store(conn, config)  # base: every rule crashes on license=None
    assert summary["total"] == 2
    rows = {
        row["corpus"]: row["license"]
        for row in conn.execute("SELECT corpus, license FROM detection_rules").fetchall()
    }
    assert rows == {"demo": "unknown", "demo2": "unknown"}


# ── Item 3: progress SSE — "cancelled" is a terminal status ───────────────

def test_progress_stream_closes_on_cancelled_status_issue_1275(monkeypatch):
    from starlette.requests import Request

    from api.routes import progress

    monkeypatch.setattr(progress, "_fetch_events_after", lambda job_id, last_id: [])
    monkeypatch.setattr(progress, "_fetch_job_status", lambda job_id: "cancelled")
    # Base behavior without "cancelled": the stream would run to the hard ceiling.
    monkeypatch.setattr(progress, "_MAX_STREAM_SECONDS", 0.0)
    monkeypatch.setattr(progress, "_DONE_GRACE_SECONDS", 0.0)
    monkeypatch.setattr(progress, "_POLL_INTERVAL_SECONDS", 0.01)

    async def run() -> list[str]:
        request = Request({"type": "http", "path": "/api/jobs/j1/progress", "headers": []})
        response = await progress.progress_stream("j1", request)
        chunks = []
        async for chunk in response.body_iterator:
            chunks.append(chunk if isinstance(chunk, str) else chunk.decode())
        return chunks

    chunks = asyncio.run(run())
    done = [c for c in chunks if c.startswith("event: done")]
    assert done, chunks
    payload = json.loads(done[-1].split("data: ", 1)[1])
    # A cancelled job ends the stream with its own status, not with the
    # "progress stream timed out" error of the 45-minute ceiling.
    assert payload == {"status": "cancelled"}


# ── Item 4: upload — a 0-byte file is a 400, not a 500 ────────────────────

def test_empty_upload_is_a_400_not_a_500_issue_1275(temp_db_client, monkeypatch):
    import api.main
    from api.paths import uploads_dir

    api.main.limiter.reset()  # 10/minute is shared by every test

    def broken(*a, **kw):     # force the filetype fallback path (as #490 tests do)
        raise RuntimeError("libmagic not found")

    monkeypatch.setattr("api.routes.upload.magic.from_buffer", broken)
    uploads = uploads_dir()
    uploads.mkdir(parents=True, exist_ok=True)

    with patch("api.worker.run_pipeline_async", return_value="started"):
        resp = temp_db_client.post(
            "/api/upload",
            files={"file": ("r.txt", io.BytesIO(b""), "application/octet-stream")},
        )
    assert resp.status_code == 400
    assert "empty file" in resp.json()["detail"]
    assert list(uploads.iterdir()) == []  # the empty file is cleaned up


# ── Item 5: --push-taxii — failure_count > 0 means exit non-zero ──────────

def _stix_bundle_green() -> dict:
    sid = lambda kind, name: f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'issue-1275/' + name)}"  # noqa: E731
    green_id = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
    return {
        "type": "bundle",
        "id": sid("bundle", "green"),
        "objects": [
            {
                "type": "marking-definition",
                "id": green_id,
                "spec_version": "2.1",
                "created": "2017-01-20T00:00:00.000Z",
                "definition_type": "tlp",
                "definition": {"tlp": "green"},
            },
            {
                "type": "indicator",
                "id": sid("indicator", "198.51.100.42"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.42']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "name": "test-ioc",
                "object_marking_refs": [green_id],
            },
        ],
    }


def test_push_taxii_failure_count_printed_and_exits_nonzero_issue_1275(monkeypatch, tmp_path, capsys):
    import stix2

    import api.db as db
    import api.taxii_client as taxii_client
    import main

    monkeypatch.setattr(db, "DATABASE_URL", None)

    fake_result = SimpleNamespace(
        entities=[],
        llm_result=None,
        ran=lambda _stage: False,
        ioc_coverage=None,
        bundle=stix2.Bundle(**_stix_bundle_green(), allow_custom=True),
        stages=[],
        valid=True,
        validation="validated",
    )
    monkeypatch.setattr(main, "run_document", lambda doc, opts, hooks: fake_result)

    # The TAXII server accepted the POST but reports 2 failed objects.
    push_res = taxii_client.TaxiiPushResult(
        collection_id="col-1",
        api_root="http://taxii.local/api1/",
        objects_sent=3,
        batches=1,
        status="complete",
        success_count=1,
        failure_count=2,
        pending_count=0,
        status_ids=["st-1"],
        idempotency_key="k" * 32,
    )
    monkeypatch.setattr(
        taxii_client, "push_validated_bundle_from_env",
        lambda bundle_bytes, tlp_level: push_res,
    )

    report = tmp_path / "report.txt"
    report.write_text("report", encoding="utf-8")
    out = tmp_path / "bundle.json"
    monkeypatch.setattr(
        "sys.argv",
        ["main.py", "--no-llm", str(report), "--output", str(out), "--push-taxii"],
    )
    try:
        main.main()
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)

    captured = capsys.readouterr().out
    assert "failure_count=2" in captured   # base: never printed
    assert code == 1                       # base: exit 0 despite failure_count=2


# ── Item 6: /graph/:jobId keyed by jobId + debounce cleanup nulls the timer ─

def test_graph_route_keyed_by_job_and_cleanup_resets_timer_issue_1275():
    app_tsx = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    assert 'path="/graph/:jobId"' in app_tsx
    assert "function GraphForJob" in app_tsx
    assert re.search(r"function GraphForJob\(\)(.*?)return <Graph key=\{jobId\} />", app_tsx, re.S)
    assert "element={<GraphForJob />}" in app_tsx

    hook = (ROOT / "frontend" / "src" / "stix" / "useDebouncedFinalize.ts").read_text(encoding="utf-8")
    m = re.search(r"useEffect\(\(\) => \{.*?return \(\) => \{(.*?)\n  \}, \[jobId\]\)", hook, re.S)
    assert m, "the unmount cleanup effect was not found"
    assert "timer.current = null" in m.group(1)
