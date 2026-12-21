"""API route and CLI integration tests for TAXII 2.1 push (#1023, ADR-0137)."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
import stix2

import main
from api.taxii_client import TAXII_MEDIA_TYPE


def _sid(kind: str, name: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'ctiparsor-taxii-api/' + name)}"


def _bundle(tlp: str = "GREEN") -> dict:
    marking_map = {
        "CLEAR": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
        "GREEN": ("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
        "AMBER": ("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
        "RED": ("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
    }
    mid, tlp_val = marking_map[tlp]
    ident_id = _sid("identity", "ctiparsor")
    ind_id = _sid("indicator", "198.51.100.42")
    return {
        "type": "bundle",
        "id": _sid("bundle", tlp),
        "objects": [
            {
                "type": "marking-definition",
                "id": mid,
                "spec_version": "2.1",
                "created": "2017-01-20T00:00:00.000Z",
                "definition_type": "tlp",
                "definition": {"tlp": tlp_val},
            },
            {
                "type": "identity",
                "id": ident_id,
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "name": "CTIParsor",
                "identity_class": "organization",
                "object_marking_refs": [mid],
            },
            {
                "type": "indicator",
                "id": ind_id,
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.42']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "name": "test-ioc",
                "object_marking_refs": [mid],
            },
        ],
    }


BUNDLE_GREEN = _bundle("GREEN")
BUNDLE_GREEN_JSON = json.dumps(BUNDLE_GREEN)


def _add_job(db, job_id: str, *, status: str = "completed", **cols) -> None:
    ts = db.now_iso()
    fields = {
        "id": job_id,
        "original_filename": "report.txt",
        "status": status,
        "bundle_review_revision": 0,   # a bundle of the current rows
        "created_at": ts,
        "updated_at": ts,
        **cols,
    }
    with db.get_conn() as conn:
        conn.execute(
            f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
            tuple(fields.values()),
        )
        conn.commit()


class _TaxiiServer:
    def __init__(self, *, status_code: int = 200, collection_id: str = "col-1"):
        self.hits: list[dict] = []
        self.status_code = status_code
        self.collection_id = collection_id
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def _reply(self, code: int, body: dict) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", TAXII_MEDIA_TYPE)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                owner.hits.append({
                    "method": "GET",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                })
                if self.path == "/taxii2/":
                    self._reply(200, {"title": "Test", "default": "/api1/", "api_roots": ["/api1/"]})
                elif self.path == "/api1/collections/":
                    self._reply(200, {
                        "collections": [{
                            "id": owner.collection_id,
                            "title": "Test Col",
                            "can_read": True,
                            "can_write": True,
                        }]
                    })
                else:
                    self._reply(404, {"title": "Not Found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                owner.hits.append({
                    "method": "POST",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                })
                if self.path == f"/api1/collections/{owner.collection_id}/objects/":
                    if owner.status_code not in (200, 202):
                        self._reply(owner.status_code, {"title": "Error"})
                        return
                    objs = json.loads(body).get("objects", [])
                    self._reply(owner.status_code, {
                        "id": "st-1",
                        "status": "complete" if owner.status_code == 200 else "pending",
                        "total_count": len(objs),
                        "success_count": len(objs) if owner.status_code == 200 else 0,
                        "failure_count": 0,
                        "pending_count": 0 if owner.status_code == 200 else len(objs),
                    })
                else:
                    self._reply(404, {"title": "Not Found"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture()
def taxii_server():
    servers: list[_TaxiiServer] = []

    def make(*, status_code: int = 200, collection_id: str = "col-1") -> _TaxiiServer:
        srv = _TaxiiServer(status_code=status_code, collection_id=collection_id)
        servers.append(srv)
        return srv

    yield make
    for srv in servers:
        srv.close()


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture()
def taxii_env(monkeypatch, tmp_path, taxii_server):
    srv = taxii_server()
    auth_file = tmp_path / "taxii.token"
    auth_file.write_text("taxii-secret-token\n", encoding="utf-8")
    os.chmod(auth_file, 0o600)
    monkeypatch.setenv("TAXII_SERVER_URL", srv.url)
    monkeypatch.setenv("TAXII_COLLECTION_ID", "col-1")
    monkeypatch.setenv("TAXII_AUTH_TYPE", "bearer")
    monkeypatch.setenv("TAXII_AUTH_FILE", str(auth_file))
    monkeypatch.setenv("TAXII_MAX_TLP", "GREEN")
    monkeypatch.setenv("TAXII_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("TAXII_RETRY_BACKOFF_S", "0")
    monkeypatch.setenv("TAXII_TIMEOUT_S", "5")
    return srv, auth_file


# ── API Route Tests ──────────────────────────────────────────────────────────

def test_taxii_route_rbac_and_audit_event(temp_db, auth_client, make_user, sign_in, taxii_env):
    srv, _ = taxii_env
    _add_job(
        temp_db,
        "j-taxii-1",
        bundle_json=BUNDLE_GREEN_JSON,
        bundle_validation="validated",
        tlp_level="GREEN",
    )
    reader = make_user("reader", "rick")
    analyst = make_user("analyst", "amy")

    r_reader = auth_client.post("/api/jobs/j-taxii-1/push/taxii", headers=sign_in(reader))
    assert r_reader.status_code == 403
    assert srv.hits == []

    r_analyst = auth_client.post("/api/jobs/j-taxii-1/push/taxii", headers=sign_in(analyst))
    assert r_analyst.status_code == 200, r_analyst.text
    body = r_analyst.json()
    assert body["job_id"] == "j-taxii-1"
    assert body["collection_id"] == "col-1"
    assert body["objects_sent"] == 3
    assert body["batches"] == 1
    assert body["status"] == "complete"
    assert body["success_count"] == 3
    assert body["failure_count"] == 0
    assert body["pending_count"] == 0
    assert body["status_ids"] == ["st-1"]
    assert body["idempotency_key"] == hashlib.sha256(BUNDLE_GREEN_JSON.encode("utf-8")).hexdigest()

    # Audit trail recorded in audit_events
    with temp_db.get_conn() as conn:
        rows = conn.execute(
            "SELECT route, status, outcome, username, role FROM audit_events "
            "WHERE route='/api/jobs/{job_id}/push/taxii' ORDER BY id"
        ).fetchall()
    assert len(rows) == 2
    assert rows[0]["status"] == 403 and rows[0]["outcome"] == "refused" and rows[0]["username"] == "rick"
    assert rows[1]["status"] == 200 and rows[1]["outcome"] == "ok" and rows[1]["username"] == "amy"


def test_taxii_route_refusals_404_409_503_502(temp_db, temp_db_client, taxii_env, taxii_server, monkeypatch, caplog):
    srv, auth_file = taxii_env
    _add_job(temp_db, "j-no-bundle", status="processing")
    _add_job(
        temp_db,
        "j-invalid",
        bundle_json=BUNDLE_GREEN_JSON,
        bundle_validation="invalid",
        bundle_validation_errors=json.dumps(["bad schema"]),
        tlp_level="GREEN",
    )
    _add_job(temp_db, "j-unverified", bundle_json=BUNDLE_GREEN_JSON, bundle_validation="unverified", tlp_level="GREEN")
    _add_job(temp_db, "j-none-val", bundle_json=BUNDLE_GREEN_JSON, bundle_validation=None, tlp_level="GREEN")
    _add_job(temp_db, "j-red", bundle_json=BUNDLE_GREEN_JSON, bundle_validation="validated", tlp_level="RED")
    _add_job(temp_db, "j-bad-tlp", bundle_json=BUNDLE_GREEN_JSON, bundle_validation="validated", tlp_level="BOGUS")
    _add_job(temp_db, "j-ok", bundle_json=BUNDLE_GREEN_JSON, bundle_validation="validated", tlp_level="GREEN")

    # 404
    assert temp_db_client.post("/api/jobs/does-not-exist/push/taxii").status_code == 404

    # 409 validation & missing bundle
    assert temp_db_client.post("/api/jobs/j-no-bundle/push/taxii").status_code == 409
    r_inv = temp_db_client.post("/api/jobs/j-invalid/push/taxii")
    assert r_inv.status_code == 409 and r_inv.json()["detail"]["validation"] == "invalid"
    assert temp_db_client.post("/api/jobs/j-unverified/push/taxii").status_code == 409
    assert temp_db_client.post("/api/jobs/j-none-val/push/taxii").status_code == 409

    # 409 TLP fail-closed
    r_red = temp_db_client.post("/api/jobs/j-red/push/taxii")
    assert r_red.status_code == 409 and r_red.json()["detail"]["error"] == "tlp_too_high"
    assert temp_db_client.post("/api/jobs/j-bad-tlp/push/taxii").status_code == 409
    assert srv.hits == []

    # 409 oversized bundle
    monkeypatch.setenv("TAXII_MAX_BUNDLE_BYTES", "10")
    assert temp_db_client.post("/api/jobs/j-ok/push/taxii").status_code == 409
    monkeypatch.delenv("TAXII_MAX_BUNDLE_BYTES")

    # 503 missing TAXII_SERVER_URL / permissive auth file / bad SSRF / bad TAXII_MAX_TLP
    monkeypatch.delenv("TAXII_SERVER_URL")
    assert temp_db_client.post("/api/jobs/j-ok/push/taxii").status_code == 503
    monkeypatch.setenv("TAXII_SERVER_URL", srv.url)

    os.chmod(auth_file, 0o644)
    with caplog.at_level("WARNING"):
        r_perm = temp_db_client.post("/api/jobs/j-ok/push/taxii")
    assert r_perm.status_code == 503
    assert "taxii-secret-token" not in r_perm.text
    assert "taxii-secret-token" not in caplog.text
    os.chmod(auth_file, 0o600)

    monkeypatch.setenv("TAXII_MAX_TLP", "BOGUS")
    assert temp_db_client.post("/api/jobs/j-ok/push/taxii").status_code == 503
    monkeypatch.setenv("TAXII_MAX_TLP", "GREEN")

    monkeypatch.setenv("TAXII_SERVER_URL", "http://169.254.169.254")
    assert temp_db_client.post("/api/jobs/j-ok/push/taxii").status_code == 503

    # Job with NULL/blank tlp_level and invalid STIX_TLP returns 503 (never 500)
    _add_job(temp_db, "j-null-tlp", bundle_json=BUNDLE_GREEN_JSON, bundle_validation="validated", tlp_level=None)
    monkeypatch.setenv("TAXII_SERVER_URL", srv.url)
    monkeypatch.setenv("STIX_TLP", "BOGUS")
    r_bad_default = temp_db_client.post("/api/jobs/j-null-tlp/push/taxii")
    assert r_bad_default.status_code == 503
    assert srv.hits == []
    monkeypatch.delenv("STIX_TLP", raising=False)

    # Job with low/NULL tlp_level but TLP:RED marking inside bundle_json is refused fail-closed (409)
    bundle_red_json = json.dumps(_bundle("RED"))
    _add_job(
        temp_db,
        "j-green-with-red-bundle",
        bundle_json=bundle_red_json,
        bundle_validation="validated",
        tlp_level="GREEN",
    )
    _add_job(
        temp_db,
        "j-null-with-red-bundle",
        bundle_json=bundle_red_json,
        bundle_validation="validated",
        tlp_level=None,
    )
    monkeypatch.setenv("STIX_TLP", "CLEAR")
    for jid in ("j-green-with-red-bundle", "j-null-with-red-bundle"):
        r_leak = temp_db_client.post(f"/api/jobs/{jid}/push/taxii")
        assert r_leak.status_code == 409 and r_leak.json()["detail"]["error"] == "tlp_too_high"
        assert r_leak.json()["detail"]["job_tlp_level"] == "RED"
    assert srv.hits == []
    monkeypatch.delenv("STIX_TLP", raising=False)

    # 502 upstream rejection
    srv_err = taxii_server(status_code=403)
    monkeypatch.setenv("TAXII_SERVER_URL", srv_err.url)
    assert temp_db_client.post("/api/jobs/j-ok/push/taxii").status_code == 502


# ── CLI --push-taxii Tests ───────────────────────────────────────────────────

def _cli_exit(monkeypatch, *argv: str) -> int:
    monkeypatch.setattr("sys.argv", ["main.py", *argv])
    try:
        main.main()
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    return 0


def _fake_result(bundle: dict | None, *, valid: bool, validation: str | None) -> SimpleNamespace:
    stix_bundle = stix2.Bundle(**bundle, allow_custom=True) if bundle is not None else None
    return SimpleNamespace(
        entities=[],
        llm_result=None,
        ran=lambda _stage: False,
        ioc_coverage=None,
        bundle=stix_bundle,
        stages=[],
        valid=valid,
        validation=validation,
    )


def test_cli_push_taxii_happy_path_and_refusals(monkeypatch, tmp_path, taxii_env, taxii_server, capsys):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", None)
    srv, _ = taxii_env
    out = tmp_path / "bundle.json"
    out.write_text(BUNDLE_GREEN_JSON, encoding="utf-8")

    # Happy path
    monkeypatch.setattr(
        main,
        "run_document",
        lambda doc, opts, hooks: _fake_result(BUNDLE_GREEN, valid=True, validation="validated"),
    )
    code = _cli_exit(monkeypatch, "--no-llm", "report.txt", "--output", str(out), "--push-taxii")
    assert code == 0
    captured = capsys.readouterr().out
    assert "TAXII 2.1" in captured
    assert len([h for h in srv.hits if h["method"] == "POST"]) == 1

    # Refuses unverified (even though normal CLI exits 0 on unverified)
    hits_before = len(srv.hits)
    monkeypatch.setattr(
        main,
        "run_document",
        lambda doc, opts, hooks: _fake_result(BUNDLE_GREEN, valid=True, validation="unverified"),
    )
    assert _cli_exit(monkeypatch, "--no-llm", "report.txt", "--output", str(out), "--push-taxii") == 1
    assert len(srv.hits) == hits_before

    # Refuses invalid
    monkeypatch.setattr(
        main,
        "run_document",
        lambda doc, opts, hooks: _fake_result(BUNDLE_GREEN, valid=False, validation="invalid"),
    )
    assert _cli_exit(monkeypatch, "--no-llm", "report.txt", "--output", str(out), "--push-taxii") == 1
    assert len(srv.hits) == hits_before

    # Refuses high TLP from bundle markings
    red_bundle = _bundle("RED")
    red_out = tmp_path / "red_bundle.json"
    red_out.write_text(json.dumps(red_bundle), encoding="utf-8")
    monkeypatch.setattr(
        main,
        "run_document",
        lambda doc, opts, hooks: _fake_result(red_bundle, valid=True, validation="validated"),
    )
    assert _cli_exit(monkeypatch, "--no-llm", "report.txt", "--output", str(red_out), "--push-taxii") == 1
    assert len(srv.hits) == hits_before

    # Refuses upstream error (exits 1)
    srv_err = taxii_server(status_code=500)
    monkeypatch.setenv("TAXII_SERVER_URL", srv_err.url)
    monkeypatch.setattr(
        main,
        "run_document",
        lambda doc, opts, hooks: _fake_result(BUNDLE_GREEN, valid=True, validation="validated"),
    )
    assert _cli_exit(monkeypatch, "--no-llm", "report.txt", "--output", str(out), "--push-taxii") == 1


def test_cli_push_taxii_directory_and_stix_tlp_fallback(monkeypatch, tmp_path, taxii_env, capsys):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", None)
    srv, _ = taxii_env
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    (in_dir / "a.txt").write_text("report", encoding="utf-8")

    # Unmarked bundle falls back to STIX_TLP (RED > TAXII_MAX_TLP=GREEN -> exits 1)
    unmarked = {
        "type": "bundle",
        "id": _sid("bundle", "unmarked"),
        "objects": [
            {
                "type": "identity",
                "id": _sid("identity", "u"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "name": "U",
                "identity_class": "organization",
            }
        ],
    }
    monkeypatch.setenv("STIX_TLP", "red")
    monkeypatch.setattr(
        main,
        "run_document",
        lambda doc, opts, hooks: _fake_result(unmarked, valid=True, validation="validated"),
    )
    assert _cli_exit(
        monkeypatch, "--no-llm", "--input-dir", str(in_dir), "--output-dir", str(out_dir), "--push-taxii"
    ) == 1
    assert srv.hits == []

    # With STIX_TLP=green -> directory push succeeds (exits 0)
    monkeypatch.setenv("STIX_TLP", "green")
    assert _cli_exit(
        monkeypatch, "--no-llm", "--input-dir", str(in_dir), "--output-dir", str(out_dir), "--push-taxii"
    ) == 0
    assert len([h for h in srv.hits if h["method"] == "POST"]) == 1

    # 2 files in input_dir: 1 succeeds and 1 fails TAXII push -> summary printed and exits 1
    srv.hits.clear()
    (in_dir / "b.txt").write_text("report b", encoding="utf-8")
    red_bundle = _bundle("RED")

    def run_mixed(doc, opts, hooks):
        if "a.txt" in str(doc.file_path):
            return _fake_result(BUNDLE_GREEN, valid=True, validation="validated")
        return _fake_result(red_bundle, valid=True, validation="validated")

    capsys.readouterr()
    monkeypatch.setattr(main, "run_document", run_mixed)
    assert _cli_exit(
        monkeypatch, "--no-llm", "--input-dir", str(in_dir), "--output-dir", str(out_dir), "--push-taxii"
    ) == 1
    out_text = capsys.readouterr().out
    assert "RÉSUMÉ — 2 rapport(s) traité(s)" in out_text
    assert "✔  a.txt" in out_text
    assert "✖  b.txt" in out_text
    assert len([h for h in srv.hits if h["method"] == "POST"]) == 1


def test_taxii_route_unrecognized_or_spoofed_bundle_tlp_returns_409_not_500(temp_db, temp_db_client, taxii_env):
    srv, _ = taxii_env
    unknown_tlp_bundle = {
        "type": "bundle",
        "id": _sid("bundle", "unknown-tlp-api"),
        "objects": [
            {
                "type": "marking-definition",
                "id": _sid("marking-definition", "eyes-only"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "definition_type": "tlp",
                "name": "TLP:EYES_ONLY",
                "definition": {"tlp": "eyes_only"},
            },
            {
                "type": "indicator",
                "id": _sid("indicator", "u-api"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.77']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "object_marking_refs": [_sid("marking-definition", "eyes-only")],
            },
        ],
    }
    _add_job(
        temp_db,
        "j-unknown-bundle-tlp",
        bundle_json=json.dumps(unknown_tlp_bundle),
        bundle_validation="validated",
        tlp_level="GREEN",
    )
    resp = temp_db_client.post("/api/jobs/j-unknown-bundle-tlp/push/taxii")
    assert resp.status_code == 409
    assert resp.json()["detail"]["error"] == "tlp_too_high"
    assert srv.hits == []
