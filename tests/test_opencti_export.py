# tests/test_opencti_export.py
"""The OpenCTI export (#677, ADR-0118): administered destinations, the push of a
validated bundle, its ledger, and the network-safety rules of the client.

The NOMINAL case (push OK, objects readable, no duplicate on a second push) runs
against the REAL throwaway OpenCTI of docker/opencti-test on 127.0.0.1:4000 — no
mock for it.  Those tests skip when the instance is not up:

    wsl -u root -e docker compose -f docker/opencti-test/compose.yaml up -d

(each needs docker/opencti-test/.env with OPENCTI_ADMIN_TOKEN, as
scripts/check_opencti_candidate.sh writes it for its own run).

Everything else runs against local loopback servers of this process (redirects,
caps, timeouts, bad TLS) and the API itself on the test database.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from api.opencti_client import (
    DestinationError,
    OpenCTIClient,
    ResponseError,
    TokenError,
    check_url,
    parse_json_bounded,
    read_token,
)

REPO = Path(__file__).resolve().parent.parent
BUNDLE_FIXTURE = REPO / "tests" / "fixtures" / "baselines" / "opencti_report.json"

# A small STIX 2.1 bundle for the route tests (the integration test uses the real
# OpenCTI fixture instead).  Deterministic ids, so a re-push dedupes at OpenCTI.
def _sid(kind: str, name: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'ctiparsor-test/' + name)}"


def _bundle() -> dict:
    identity = {"type": "identity", "id": _sid("identity", "ctiparsor"), "name": "CTIParsor Test",
                "identity_class": "organization"}
    marking = {"type": "marking-definition", "id": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
               "definition_type": "tlp", "definition": {"tlp": "amber"}}
    indicator = {"type": "indicator", "id": _sid("indicator", "185.220.101.45"),
                 "pattern": "[ipv4-addr:value = '185.220.101.45']",
                 "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00.000Z", "name": "test indicator",
                 "created_by_ref": identity["id"], "object_marking_refs": [marking["id"]]}
    report = {"type": "report", "id": _sid("report", "test-report"), "name": "CTIParsor test report",
              "published": "2026-01-01T00:00:00.000Z", "object_refs": [indicator["id"], identity["id"]],
              "created_by_ref": identity["id"], "object_marking_refs": [marking["id"]]}
    return {"type": "bundle", "id": _sid("bundle", "test"), "objects": [identity, marking, indicator, report]}


BUNDLE = _bundle()
BUNDLE_JSON = json.dumps(BUNDLE)


def _add_job(db, job_id: str, *, status: str = "completed", **cols) -> None:
    ts = db.now_iso()
    # bundle_review_revision 0, the column default of review_revision: a bundle of the current rows.
    fields = {"id": job_id, "original_filename": "report.txt", "status": status, "bundle_review_revision": 0,
              "created_at": ts, "updated_at": ts, **cols}
    with db.get_conn() as conn:
        conn.execute(
            f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
            tuple(fields.values()),
        )
        conn.commit()


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture()
def token_file(tmp_path, monkeypatch):
    """OPENCTI_TOKEN_FILE pointing at a chmod 600 file holding a test token."""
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


def _add_destination(db, name: str = "opencti", url: str = "https://opencti.example.org", max_tlp: str = "RED"):
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO export_destinations (name, url, max_tlp, created_at, updated_at) VALUES (?,?,?,?,?)",
            (name, url, max_tlp, ts, ts),
        )
        conn.commit()


# ── A loopback HTTP server that records what it receives ─────────────────────

class _Recorder:
    def __init__(self, routes):
        self.routes = routes            # path -> (status, headers, body) or callable
        self.hits: list[dict] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                # header names lowercased: httpx sends them lowercase on the wire
                owner.hits.append({"path": self.path,
                                   "headers": {k.lower(): v for k, v in self.headers.items()},
                                   "body": body})
                route = owner.routes.get(self.path)
                if callable(route):
                    route(self)
                    return
                status, headers, out = route if route else (404, {}, b"{}")
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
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


@pytest.fixture()
def make_server():
    servers: list[_Recorder] = []

    def make(routes) -> _Recorder:
        server = _Recorder(routes)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


def _graphql_ok(body: bytes = b'{"data":{"stixDomainObjectAdd":{"id":"ok-1"}}}'):
    return 200, {"Content-Type": "application/json"}, body


def _tiny_bundle() -> bytes:
    """A one-object bundle, so a push makes exactly one HTTP call to /graphql."""
    return json.dumps({"type": "bundle", "id": _sid("bundle", "tiny"), "objects": [
        {"type": "identity", "id": _sid("identity", "tiny"), "name": "Tiny",
         "identity_class": "organization"}]}).encode()


# ── Destination administration (roles and URL policy) ────────────────────────

def test_direct_export_sends_the_report_publication_fields(dev_allowlist, make_server):
    server = make_server({"/graphql": _graphql_ok(b'{"data":{"reportAdd":{"id":"ok-1"}}}')})
    client = OpenCTIClient(server.url, token="test-token")
    report = {**BUNDLE["objects"][-1], "report_types": ["threat-report"]}
    bundle = json.dumps({**BUNDLE, "objects": [report]}).encode()

    result = client.push_bundle(bundle)

    assert result["imported"] == [report["id"]] and not result["refused"]
    [hit] = server.hits
    request = json.loads(hit["body"])
    inp = request["variables"]["input"]
    assert inp["published"] == report["published"]
    assert inp["report_types"] == report["report_types"]
    assert inp["objects"] == report["object_refs"]
    assert inp["stix_id"] == report["id"] and inp["update"] is True
    assert "ReportAddInput!" in request["query"] and "reportAdd(" in request["query"]


def test_direct_export_sends_process_as_literal_graphql_variables(dev_allowlist, make_server):
    server = make_server({"/graphql": _graphql_ok(b'{"data":{"stixCyberObservableAdd":{"id":"ok-1"}}}')})
    client = OpenCTIClient(server.url, token="test-token")
    command = r"""powershell.exe -Command "Write-Output 'C:\Équipe\Notes'" """
    process = {"type": "process", "id": _sid("process", "host"), "command_line": command}
    bundle = json.dumps({**BUNDLE, "objects": [process]}).encode()

    for _ in range(2):
        result = client.push_bundle(bundle)
        assert result["imported"] == [process["id"]] and not result["refused"]
    first, second = [json.loads(hit["body"]) for hit in server.hits]
    assert first == second
    assert "$Process: ProcessAddInput" in first["query"]
    assert "Process: $Process" in first["query"] and command not in first["query"]
    assert first["variables"]["type"] == "Process"
    assert first["variables"]["Process"] == {"command_line": command}
    assert first["variables"]["stix_id"] == process["id"] and first["variables"]["update"] is True


def test_destinations_need_admin(auth_client, make_user, sign_in, monkeypatch):
    # a name resolving to one public address stands in for a real public host (no DNS here)
    real_gai = socket.getaddrinfo

    def fake_gai(host, port, *args, **kw):
        if host == "public.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return real_gai(host, port, *args, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    monkeypatch.delenv("OPENCTI_DEV_ALLOWLIST", raising=False)
    admin = make_user("admin", "root")
    analyst = make_user("analyst", "amy")
    reader = make_user("reader", "rick")
    body = {"name": "opencti", "url": "https://public.example", "max_tlp": "AMBER"}
    # each sign_in re-logs the shared client in, so the cookie matches the headers returned
    assert auth_client.post("/api/export/destinations", headers=sign_in(analyst), json=body).status_code == 403
    assert auth_client.post("/api/export/destinations", headers=sign_in(reader), json=body).status_code == 403
    r = auth_client.post("/api/export/destinations", headers=sign_in(admin), json=body)
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "opencti" and r.json()["max_tlp"] == "AMBER"
    assert auth_client.get("/api/export/destinations", headers=sign_in(reader)).status_code == 403
    listed = auth_client.get("/api/export/destinations", headers=sign_in(admin)).json()
    assert [d["name"] for d in listed] == ["opencti"]
    # no token anywhere in the answer
    assert "token" not in json.dumps(listed).lower()
    # duplicate name -> 409
    assert auth_client.post("/api/export/destinations", headers=sign_in(admin), json=body).status_code == 409
    # bad max_tlp -> 422
    assert auth_client.post("/api/export/destinations", headers=sign_in(admin),
                            json={**body, "name": "x", "max_tlp": "BLACK"}).status_code == 422
    # bad name -> 422
    assert auth_client.post("/api/export/destinations", headers=sign_in(admin),
                            json={**body, "name": "a/b"}).status_code == 422
    # delete
    assert auth_client.delete("/api/export/destinations/nope", headers=sign_in(admin)).status_code == 404
    assert auth_client.delete("/api/export/destinations/opencti", headers=sign_in(admin)).status_code == 200
    assert auth_client.get("/api/export/destinations", headers=sign_in(admin)).json() == []


def test_destination_url_policy_at_creation(auth_client, make_user, sign_in, monkeypatch):
    admin_h = sign_in(make_user("admin", "root"))
    monkeypatch.delenv("OPENCTI_DEV_ALLOWLIST", raising=False)
    # a name that resolves to one public address stands in for a real public host
    real_gai = socket.getaddrinfo

    def fake_gai(host, port, *args, **kw):
        if host == "public.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return real_gai(host, port, *args, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    counter = [0]

    def create(url):
        counter[0] += 1
        return auth_client.post("/api/export/destinations", headers=admin_h,
                                json={"name": f"d{counter[0]}", "url": url, "max_tlp": "RED"})

    assert create("http://public.example").status_code == 400            # http refused
    assert create("https://10.0.0.1").status_code == 400                 # private literal
    assert create("https://127.0.0.1:4000").status_code == 400           # loopback literal
    assert create("https://[::1]").status_code == 400                    # v6 loopback
    assert create("https://169.254.169.254").status_code == 400          # metadata endpoint
    assert create("https://localhost").status_code == 400                # blocked name
    assert create("https://public.example/graphql").status_code == 400   # base URL only, no path
    assert create("https://user:pw@public.example").status_code == 400   # credentials in URL
    assert create("https://public.example").status_code == 200           # public https name: ok
    # With the dev allowlist, loopback over http is allowed:
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1:4000")
    assert create("http://127.0.0.1:4000").status_code == 200
    # ...but the allowlist cannot open a non-loopback private range:
    assert create("http://10.0.0.1:4000").status_code == 400
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "10.0.0.1")             # an allowlist entry that is not loopback
    assert create("http://10.0.0.1:4000").status_code == 400


# ── The client's URL policy (unit) ───────────────────────────────────────────

def test_check_url_rules(monkeypatch):
    monkeypatch.delenv("OPENCTI_DEV_ALLOWLIST", raising=False)
    with pytest.raises(DestinationError):
        check_url("http://example.com")                 # http refused outright
    with pytest.raises(DestinationError):
        check_url("https://192.168.1.10")               # private literal
    with pytest.raises(DestinationError):
        check_url("https://127.0.0.1")                  # loopback literal
    with pytest.raises(DestinationError):
        check_url("https://100.64.0.1")                 # RFC 6598 shared space
    with pytest.raises(DestinationError):
        check_url("https://example.com/path")           # base URL only
    with pytest.raises(DestinationError):
        check_url("https://u:p@example.com")            # userinfo
    with pytest.raises(DestinationError):
        check_url("")                                   # empty

    # a hostname that resolves to 127.0.0.1 is refused (hors allowlist dev), and a mix
    # of one public and one private answer is refused too: ALL addresses must be public
    real_gai = socket.getaddrinfo

    def fake_gai(host, port, *args, **kw):
        if host == "evil.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        if host == "flip.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port))]
        return real_gai(host, port, *args, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    with pytest.raises(DestinationError):
        check_url("https://evil.example")
    with pytest.raises(DestinationError):
        check_url("https://flip.example")
    # dev allowlist admits a loopback-resolving host over http
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "evil.example:4000")
    d = check_url("http://evil.example:4000")
    assert d.host == "evil.example" and d.port == 4000 and d.ips == ("127.0.0.1",)
    # ...but an allowlisted host that also resolves to a non-loopback address is refused
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "flip.example")
    with pytest.raises(DestinationError):
        check_url("http://flip.example")


def test_parse_json_bounded():
    assert parse_json_bounded(b'{"a": [1, 2, {"b": null}]}') == {"a": [1, 2, {"b": None}]}
    with pytest.raises(ResponseError):
        parse_json_bounded(b'{"a": ' + b"[" * 100 + b"]" * 100 + b"}")     # too deep
    with pytest.raises(ResponseError):
        parse_json_bounded(b'{"a": NaN}')                                 # not valid JSON
    with pytest.raises(ResponseError):
        parse_json_bounded(b"not json")
    with pytest.raises(ResponseError):
        parse_json_bounded(b'{"a": "\xff\xfe"}')                          # not UTF-8


def test_read_token_file_rules(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENCTI_TOKEN_FILE", raising=False)
    with pytest.raises(TokenError):
        read_token()
    path = tmp_path / "tok"
    path.write_text("secret-value\n")
    os.chmod(path, 0o600)
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(path))
    assert read_token() == "secret-value"
    os.chmod(path, 0o644)                                                 # group/other readable
    with pytest.raises(TokenError):
        read_token()
    os.chmod(path, 0o600)
    path.write_text("   \n")
    with pytest.raises(TokenError):
        read_token()
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(tmp_path / "missing"))
    with pytest.raises(TokenError):
        read_token()


# ── Redirects, caps, TLS: real local servers ─────────────────────────────────

def test_redirect_cross_origin_drops_authorization(dev_allowlist, make_server):
    server_b = make_server({"/graphql": _graphql_ok()})
    server_a = make_server({"/graphql": (302, {"Location": server_b.url + "/graphql"}, b"")})

    client = OpenCTIClient(server_a.url, token="test-token-0123456789", timeout_s=5, max_response_bytes=10_000)
    answer = client.push_bundle(_tiny_bundle())
    assert answer["imported"] == [_sid("identity", "tiny")] and answer["refused"] == []
    # A got the bearer, B (a cross-origin hop — different port) did not
    assert server_b.hits[0]["headers"].get("authorization") is None
    assert server_a.hits[0]["headers"].get("authorization") == "Bearer test-token-0123456789"


def test_redirect_same_origin_keeps_authorization(dev_allowlist, make_server):
    server = make_server({
        "/graphql": (302, {"Location": "/landing"}, b""),
        "/landing": _graphql_ok(),
    })
    client = OpenCTIClient(server.url, token="test-token-0123456789", timeout_s=5, max_response_bytes=10_000)
    answer = client.push_bundle(_tiny_bundle())
    assert answer["imported"] == [_sid("identity", "tiny")]
    assert all(h["headers"].get("authorization") == "Bearer test-token-0123456789" for h in server.hits)


def test_redirect_to_non_public_host_is_refused(dev_allowlist, make_server, monkeypatch):
    server = make_server({"/graphql": (302, {"Location": "https://internal.example/graphql"}, b"")})
    real_gai = socket.getaddrinfo

    def fake_gai(host, port, *args, **kw):
        if host == "internal.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.9.8.7", port))]
        return real_gai(host, port, *args, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    # the dev allowlist covers 127.0.0.1 (the first hop) but not internal.example:
    # the redirect to a private-resolving host must be refused at the hop
    client = OpenCTIClient(server.url, token="t", timeout_s=5, max_response_bytes=10_000)
    with pytest.raises(ResponseError):
        client.push_bundle(_tiny_bundle())


def test_response_cap_without_content_length(dev_allowlist, make_server):
    big = b'{"data": "' + b"x" * (2 * 1024 * 1024) + b'"}'

    class NoCLHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()                     # HTTP/1.0-style: no Content-Length, close delimits
            self.wfile.write(big)
            self.close_connection = True

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), NoCLHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = OpenCTIClient(f"http://127.0.0.1:{httpd.server_address[1]}", token="t",
                               timeout_s=5, max_response_bytes=1024)
        with pytest.raises(ResponseError):
            client.push_bundle(_tiny_bundle())
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_deep_json_answer_refused(dev_allowlist, make_server):
    deep = b'{"data": ' + b"[" * 200 + b"]" * 200 + b"}"
    server = make_server({"/graphql": _graphql_ok(deep)})
    client = OpenCTIClient(server.url, token="t", timeout_s=5, max_response_bytes=10_000_000)
    with pytest.raises(ResponseError):
        client.push_bundle(_tiny_bundle())


def test_http_error_answer(dev_allowlist, make_server):
    server = make_server({"/graphql": (500, {"Content-Type": "application/json"}, b'{"errors":[{"message":"boom"}]}')})
    client = OpenCTIClient(server.url, token="t", timeout_s=5, max_response_bytes=10_000)
    with pytest.raises(ResponseError):
        client.push_bundle(_tiny_bundle())


def test_bad_certificate_refused(dev_allowlist, tmp_path):
    """A real TLS server with a self-signed certificate on loopback: the push must
    fail the certificate check (the dev allowlist opens the ADDRESS, never TLS)."""
    import datetime
    import ipaddress as _ip

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(_ip.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert_file), str(key_file))
    httpd.socket = server_ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = OpenCTIClient(f"https://127.0.0.1:{httpd.server_address[1]}", token="t",
                               timeout_s=5, max_response_bytes=10_000)
        with pytest.raises(ResponseError):
            client.push_bundle(_tiny_bundle())
    finally:
        httpd.shutdown()
        httpd.server_close()


# ── The route: refusals ──────────────────────────────────────────────────────

def test_export_route_refusals(temp_db, temp_db_client, token_file, dev_allowlist):
    _add_job(temp_db, "j-no-bundle", status="processing")
    _add_job(temp_db, "j-invalid", status="for_review", bundle_json=BUNDLE_JSON, bundle_validation="invalid",
             bundle_validation_errors=json.dumps(["bad id"]))
    _add_job(temp_db, "j-ok", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
             tlp_level="RED")
    _add_destination(temp_db, "opencti", "http://127.0.0.1:4000", "GREEN")

    r = temp_db_client.post("/api/jobs/nope/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 404
    r = temp_db_client.post("/api/jobs/j-no-bundle/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 409
    r = temp_db_client.post("/api/jobs/j-invalid/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 409 and r.json()["detail"]["validation"] == "invalid"
    # unknown destination -> 400 ; a URL as destination -> 400
    assert temp_db_client.post("/api/jobs/j-ok/export/opencti", json={"destination": "nope"}).status_code == 400
    assert temp_db_client.post("/api/jobs/j-ok/export/opencti",
                              json={"destination": "http://127.0.0.1:4000"}).status_code == 400
    # TLP fail-closed: RED job, destination max GREEN -> 409
    r = temp_db_client.post("/api/jobs/j-ok/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 409 and r.json()["detail"]["error"] == "tlp_too_high"
    # the ledger stays empty: nothing was pushed
    assert temp_db_client.get("/api/jobs/j-ok/export").json() == []


@pytest.mark.parametrize("tlp_level", [None, "GREEN"])
@pytest.mark.parametrize("path", ["export/opencti", "export/opencti/preview"])
def test_the_marking_written_in_the_bundle_counts(temp_db, temp_db_client, token_file, dev_allowlist,
                                                  monkeypatch, tlp_level, path):
    """#713: a report finalized under STIX_TLP=AMBER, then exported under STIX_TLP=GREEN, left as GREEN."""
    monkeypatch.setenv("STIX_TLP", "GREEN")
    _add_job(temp_db, "j-amber", bundle_json=BUNDLE_JSON, bundle_validation="validated", tlp_level=tlp_level)
    _add_destination(temp_db, "opencti", "http://127.0.0.1:4000", "GREEN")
    r = temp_db_client.post(f"/api/jobs/j-amber/{path}", json={"destination": "opencti"})
    assert r.status_code == 409 and r.json()["detail"]["error"] == "tlp_too_high"
    assert r.json()["detail"]["job_tlp_level"] == "AMBER"
    assert temp_db_client.get("/api/jobs/j-amber/export").json() == []


def test_a_bundle_whose_marking_is_unknown_is_not_exported(temp_db, temp_db_client, token_file, dev_allowlist):
    bundle = json.loads(BUNDLE_JSON)
    _mark_with_an_unknown_level(bundle)
    _add_job(temp_db, "j-odd", bundle_json=json.dumps(bundle), bundle_validation="validated", tlp_level="GREEN")
    _add_destination(temp_db, "opencti", "http://127.0.0.1:4000", "RED")
    r = temp_db_client.post("/api/jobs/j-odd/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 409 and "TLP" in r.json()["detail"]
    assert temp_db_client.get("/api/jobs/j-odd/export").json() == []


def test_export_token_absent_is_explicit(temp_db, temp_db_client, dev_allowlist, monkeypatch):
    _add_job(temp_db, "j1", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
             tlp_level="AMBER")
    _add_destination(temp_db, "opencti", "http://127.0.0.1:4000", "RED")
    monkeypatch.delenv("OPENCTI_TOKEN_FILE", raising=False)
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 503 and "OPENCTI_TOKEN_FILE" in r.json()["detail"]


def test_export_token_file_perms_refused_and_never_logged(temp_db, temp_db_client, dev_allowlist,
                                                          tmp_path, monkeypatch, caplog):
    _add_job(temp_db, "j1", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
             tlp_level="AMBER")
    _add_destination(temp_db, "opencti", "http://127.0.0.1:4000", "RED")
    bad = tmp_path / "tok"
    bad.write_text("secret-token-value\n")
    os.chmod(bad, 0o644)                                     # group/other readable: refused
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(bad))
    with caplog.at_level("WARNING"):
        r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 503
    assert "secret-token-value" not in r.text
    assert "secret-token-value" not in caplog.text           # the token is never logged


def test_sweep_marks_interrupted_rows(temp_db, temp_db_client, token_file, dev_allowlist):
    from api.routes.export import _sweep_interrupted
    _add_job(temp_db, "j1", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
             tlp_level="AMBER")
    ts_old = "2000-01-01T00:00:00+00:00"
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO export_jobs (job_id, destination, status, attempts, idempotency_key, created_at, updated_at) "
            "VALUES ('j1','opencti','sending',1,'abc',?,?)",
            (ts_old, ts_old),
        )
        conn.commit()
    _sweep_interrupted()
    rows = temp_db_client.get("/api/jobs/j1/export").json()
    assert rows[0]["status"] == "failed" and "interrupted" in rows[0]["error"]


# ── The route: delivered, idempotency, attempts (local loopback server) ─────

def test_delivered_and_second_push_short_circuits(temp_db, temp_db_client, token_file, dev_allowlist, make_server):
    server = make_server({"/graphql": _graphql_ok()})
    _add_job(temp_db, "j1", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
             tlp_level="AMBER")
    _add_destination(temp_db, "opencti", server.url, "RED")
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "delivered" and body["attempts"] == 1
    assert body["idempotency_key"] == hashlib.sha256(BUNDLE_JSON.encode()).hexdigest()
    # per-object import: 3 objects sent (identity, indicator, report), the TLP marking skipped
    assert body["result"]["objects"] == 4
    assert sorted(body["result"]["imported"]) == sorted([BUNDLE["objects"][0]["id"],
                                                        BUNDLE["objects"][2]["id"], BUNDLE["objects"][3]["id"]])
    assert body["result"]["refused"] == []
    assert len(body["result"]["skipped"]) == 1
    assert len(server.hits) == 3                       # one mutation per object
    # the token went as a bearer header, each object as a JSON GraphQL call
    assert all(h["headers"].get("authorization") == "Bearer test-token-0123456789" for h in server.hits)
    assert all(h["headers"].get("content-type") == "application/json" for h in server.hits)
    assert BUNDLE["objects"][3]["id"].encode() in server.hits[-1]["body"]
    # second push of the same bundle: the delivered record is answered, nothing is sent
    r2 = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r2.status_code == 200 and r2.json()["status"] == "delivered" and r2.json()["attempts"] == 1
    assert len(server.hits) == 3                       # still the 3 of the first push: nothing re-sent
    rows = temp_db_client.get("/api/jobs/j1/export").json()
    assert len(rows) == 1 and rows[0]["status"] == "delivered"


def test_unreachable_destination_fails_after_max_attempts(temp_db, temp_db_client, token_file, dev_allowlist,
                                                          make_server, monkeypatch):
    monkeypatch.setenv("OPENCTI_TIMEOUT_S", "1")
    monkeypatch.setenv("OPENCTI_MAX_ATTEMPTS", "3")

    class SlowHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            time.sleep(5)                       # never answers within the 1 s timeout
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        _add_job(temp_db, "j1", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
                 tlp_level="AMBER")
        _add_destination(temp_db, "opencti", f"http://127.0.0.1:{httpd.server_address[1]}", "RED")
        r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
        assert r.status_code == 502, r.text
        detail = r.json()["detail"]
        assert detail["status"] == "failed" and detail["attempts"] == 3
        rows = temp_db_client.get("/api/jobs/j1/export").json()
        assert rows[0]["status"] == "failed" and rows[0]["attempts"] == 3 and rows[0]["error"]
        # a re-push after the attempts are spent is an explicit 409, not a silent retry
        assert temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"}).status_code == 409
    finally:
        httpd.shutdown()
        httpd.server_close()


# ── Nominal case: the REAL docker/opencti-test instance ──────────────────────

def _opencti_admin_token():
    """The admin token of the throwaway OpenCTI, from docker/opencti-test/.env, and
    None when the instance is not up on 127.0.0.1:4000."""
    env_file = REPO / "docker" / "opencti-test" / ".env"
    token = None
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("OPENCTI_ADMIN_TOKEN="):
                token = line.split("=", 1)[1].strip()
    if not token:
        return None
    try:
        with socket.create_connection(("127.0.0.1", 4000), timeout=2):
            pass
    except OSError:
        return None
    import httpx
    try:
        r = httpx.post("http://127.0.0.1:4000/graphql", timeout=10,
                       json={"query": "{ about { version } }"},
                       headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError:
        return None
    if r.status_code != 200 or '"version"' not in r.text:
        return None
    return token


OPENCTI_ADMIN_TOKEN = _opencti_admin_token()
requires_opencti = pytest.mark.skipif(
    OPENCTI_ADMIN_TOKEN is None,
    reason="docker/opencti-test is not running on 127.0.0.1:4000 (start it with "
           "wsl -u root -e docker compose -f docker/opencti-test/compose.yaml up -d, "
           "with docker/opencti-test/.env holding OPENCTI_ADMIN_TOKEN)",
)


def _graphql(query: str, variables: dict | None = None) -> dict:
    import httpx
    r = httpx.post("http://127.0.0.1:4000/graphql", timeout=30,
                   json={"query": query, "variables": variables or {}},
                   headers={"Authorization": f"Bearer {OPENCTI_ADMIN_TOKEN}"})
    r.raise_for_status()
    return r.json()


def _stix_core_object_count() -> int:
    data = _graphql("query { stixCoreObjects(first: 500) { edges { node { id } } } }")
    return len(data["data"]["stixCoreObjects"]["edges"])


def _search_stix_core_objects(term: str) -> int:
    data = _graphql("query($s: String) { stixCoreObjects(first: 100, search: $s) { edges { node { id } } } }",
                    {"s": term})
    return len(data["data"]["stixCoreObjects"]["edges"])


def _wait_for(predicate, timeout: float = 180.0, interval: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _count_settled(timeout: float = 120.0, interval: float = 5.0) -> int | None:
    """Poll the stixCoreObjects count until two consecutive reads agree (indexing is async)."""
    deadline = time.time() + timeout
    prev = _stix_core_object_count()
    while time.time() < deadline:
        time.sleep(interval)
        cur = _stix_core_object_count()
        if cur == prev and cur > 0:
            return cur
        prev = cur
    return None


@requires_opencti
def test_push_to_real_opencti_objects_readable_no_duplicates(temp_db, temp_db_client, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("OPENCTI_RETRY_BACKOFF_S", "0")
    monkeypatch.setenv("OPENCTI_TIMEOUT_S", "30")
    token_file = tmp_path / "opencti_token"
    token_file.write_text(OPENCTI_ADMIN_TOKEN + "\n")
    os.chmod(token_file, 0o600)
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(token_file))

    # a fresh copy of the fixture with unique ids/names per run, so the test stays
    # meaningful against a throwaway instance that already holds older pushes
    bundle = json.loads(BUNDLE_FIXTURE.read_text(encoding="utf-8"))
    ren = {}
    for obj in bundle["objects"]:
        # keep the well-known TLP marking-definition id: the client skips it (the
        # platform ships it), which is part of what this test asserts
        if obj["type"] != "marking-definition":
            ren[obj["id"]] = f"{obj['type']}--{uuid.uuid4()}"
    for obj in bundle["objects"]:
        obj["id"] = ren.get(obj["id"], obj["id"])
        for ref in ("source_ref", "target_ref"):
            if ref in obj:
                obj[ref] = ren.get(obj[ref], obj[ref])
        if obj["type"] == "report":
            obj["name"] = f"{obj['name']} [{uuid.uuid4().hex[:8]}]"
    bundle_json = json.dumps(bundle)
    _add_job(temp_db, "j-real", status="completed", bundle_json=bundle_json,
             bundle_validation="validated", tlp_level="AMBER")

    # the destination is administered through the API (admin path), pointing at the test instance
    r = temp_db_client.post("/api/export/destinations",
                            json={"name": "opencti-test", "url": "http://127.0.0.1:4000", "max_tlp": "RED"})
    assert r.status_code == 200, r.text

    # the fixture has 12 objects: 1 TLP marking (shipped by the platform, skipped),
    # 8 stixCoreObjects (report, identity, intrusion-set, malware, attack-pattern,
    # indicator, ipv4-addr, file) and 3 relationships.  OpenCTI dedupes by name/value,
    # not by stix_id, so on an instance that already holds older pushes only the
    # uniquely-named report is new; readability is asserted on it, no-doublons on
    # the count staying stable.
    r = temp_db_client.post("/api/jobs/j-real/export/opencti", json={"destination": "opencti-test"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "delivered", body
    assert body["idempotency_key"] == hashlib.sha256(bundle_json.encode("utf-8")).hexdigest()

    # every object was accepted (the TLP marking-definition is shipped by the platform)
    assert body["result"]["refused"] == [], body["result"]
    assert len(body["result"]["imported"]) == 11 and body["result"]["objects"] == 12

    # the objects are readable in OpenCTI (indexing is asynchronous: poll): the report,
    # unique to this run, must be findable by its name, and the object count must settle
    report_name = next(o["name"] for o in bundle["objects"] if o["type"] == "report")
    assert _wait_for(lambda: _search_stix_core_objects(report_name) > 0), "the pushed report is not readable"
    count1 = _count_settled()
    assert count1 is not None, "object count never settled after the push"

    # second push of the same bundle to the same destination: answered from the ledger, no new push
    r2 = temp_db_client.post("/api/jobs/j-real/export/opencti", json={"destination": "opencti-test"})
    assert r2.status_code == 200 and r2.json()["status"] == "delivered" and r2.json()["attempts"] == 1
    assert _stix_core_object_count() == count1

    # a second destination row (same platform) pushes again; OpenCTI resolves by name/value
    # and upserts: the count stays stable — aucun doublon
    r = temp_db_client.post("/api/export/destinations",
                            json={"name": "opencti-test-2", "url": "http://127.0.0.1:4000", "max_tlp": "RED"})
    assert r.status_code == 200, r.text
    r3 = temp_db_client.post("/api/jobs/j-real/export/opencti", json={"destination": "opencti-test-2"})
    assert r3.status_code == 200 and r3.json()["status"] == "delivered", r3.text
    stable = _wait_for(lambda: _stix_core_object_count() == count1, timeout=120)
    assert stable, "a second import of the same bundle added objects (doublons)"

    rows = temp_db_client.get("/api/jobs/j-real/export").json()
    assert {row["destination"] for row in rows} == {"opencti-test", "opencti-test-2"}
    assert all(row["status"] == "delivered" for row in rows)


def _mark_with_an_unknown_level(bundle: dict) -> None:
    """Replace the marking by one the platform does not know: its id is not a well-known one (#1873)."""
    unknown = _sid("marking-definition", "purple")
    bundle["objects"][1]["id"] = unknown
    bundle["objects"][1]["definition"] = {"tlp": "purple"}
    for obj in bundle["objects"][2:]:
        obj["object_marking_refs"] = [unknown]
