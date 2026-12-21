"""Security review of feature 1092 — an export result over its cap stays JSON.

`api/routes/export.py` stored `json.dumps(payload)[:OPENCTI_MAX_RESULT_CHARS]`: a
result over the cap was cut mid-string, so the stored `result_json` did not
parse, and every read of the ledger row — the export answer itself (even for a
`delivered` row, on the next call) and `GET /api/jobs/{id}/export` — raised and
answered 500.  #1092 makes results bigger: up to 2000 objects, each refusal
carrying up to 300 characters of reason, against a 64 KB cap.

Fini quand: a push whose result is over the cap still answers 200, the stored
`result_json` parses, and the listing of the export ledger answers 200.
"""
from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import NAMESPACE_URL, uuid4, uuid5

import pytest


def _sid(kind: str, name: str) -> str:
    return f"{kind}--{uuid5(NAMESPACE_URL, "secrev-1092/" + name)}"


def _big_bundle(n: int = 40) -> str:
    objects = [{"type": "label", "id": _sid("label", f"l{i}"), "value": f"label-{i}"} for i in range(n)]
    return json.dumps({"type": "bundle", "id": _sid("bundle", "big"), "objects": objects})


class _ErrorServer:
    """A loopback GraphQL server refusing every mutation with a long message."""

    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                request = json.loads(raw)
                field = re.search(r"\{\s*(\w+)\s*\(", request["query"]).group(1)
                out = json.dumps({"errors": [{"message": f"the platform refuses {field}: " + "r" * 280}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture()
def token_file(tmp_path, monkeypatch):
    path = tmp_path / "opencti_token"
    path.write_text("test-token-0123456789\n")
    os.chmod(path, 0o600)
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(path))
    return path


@pytest.fixture()
def dev_allowlist(monkeypatch):
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("OPENCTI_RETRY_BACKOFF_S", "0")
    monkeypatch.setenv("OPENCTI_TIMEOUT_S", "5")
    monkeypatch.setenv("OPENCTI_MAX_RESULT_CHARS", "2048")


def _add_job(db, job_id, bundle_json):
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, bundle_json, bundle_validation, tlp_level, "
            "bundle_review_revision, created_at, updated_at) VALUES (?,?,?,?,?,?,0,?,?)",
            (job_id, "report.txt", "completed", bundle_json, "validated", "CLEAR", ts, ts),
        )
        conn.commit()


def _add_destination(db, name, url):
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO export_destinations (name, url, max_tlp, created_at, updated_at) VALUES (?,?,?,?,?)",
            (name, url, "RED", ts, ts),
        )
        conn.commit()


def test_an_over_cap_result_is_stored_as_parseable_json(temp_db, temp_db_client, token_file, dev_allowlist):
    server = _ErrorServer()
    try:
        job_id = str(uuid4())
        _add_job(temp_db, job_id, _big_bundle(40))          # 40 refusals x ~300 chars > 2048
        _add_destination(temp_db, "opencti", server.url)

        r = temp_db_client.post(f"/api/jobs/{job_id}/export/opencti", json={"destination": "opencti"})
        assert r.status_code == 200, r.text                # a delivered push answers, even over the cap
        body = r.json()
        assert body["status"] == "delivered"
        assert body["result"] is not None and len(body["result"]["refused"]) <= 40

        with temp_db.get_conn() as conn:
            stored = conn.execute("SELECT result_json FROM export_jobs WHERE job_id=?", (job_id,)).fetchone()[0]
        parsed = json.loads(stored)                        # the stored text is JSON, not a cut string
        assert parsed["objects"] == 40

        listing = temp_db_client.get(f"/api/jobs/{job_id}/export")
        assert listing.status_code == 200, listing.text    # the ledger listing does not 500 either
        assert listing.json()[0]["result"] is not None
    finally:
        server.close()


def test_bounded_result_json_keeps_valid_json_and_counts():
    from api.routes.export import _bounded_result_json

    payload = {"objects": 5000, "imported": [f"id-{i}" for i in range(500)],
               "skipped": [], "refused": [{"id": f"r{i}", "type": "label", "error": "x" * 300} for i in range(500)]}
    text = _bounded_result_json(payload, 2048)
    assert len(text) <= 2048
    parsed = json.loads(text)                               # never cut mid-string
    assert parsed["objects"] == 5000                     # the counts survive
    assert parsed.get("refused_omitted", 0) + len(parsed["refused"]) == 500

    small = {"objects": 1, "imported": ["a"], "skipped": [], "refused": []}
    assert json.loads(_bounded_result_json(small, 2048)) == small
