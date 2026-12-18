"""Unit & loopback integration tests for api/taxii_client.py (#1023, ADR-0137)."""
from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from api.taxii_client import (
    TAXII_MEDIA_TYPE,
    TaxiiAuthError,
    TaxiiBundleError,
    TaxiiClient,
    TaxiiCollectionError,
    TaxiiConfig,
    TaxiiConfigError,
    TaxiiDestinationError,
    TaxiiResponseError,
    TaxiiTlpError,
    TaxiiTlsError,
    TaxiiUpstreamError,
    check_taxii_url,
    extract_bundle_tlp,
    parse_cert_sha256,
    parse_taxii_collections,
    parse_taxii_discovery,
    parse_taxii_status,
    push_validated_bundle_from_env,
    read_taxii_auth,
    validate_collection_id,
)


def _sid(kind: str, name: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'ctiparsor-taxii/' + name)}"


def _bundle(n_indicators: int = 2, *, tlp: str | None = None) -> dict:
    objs: list[dict] = [
        {
            "type": "identity",
            "id": _sid("identity", "ctiparsor"),
            "spec_version": "2.1",
            "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z",
            "name": "CTIParsor",
            "identity_class": "organization",
        }
    ]
    marking_refs: list[str] = []
    if tlp == "RED":
        marking_refs = ["marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"]
        objs.append({
            "type": "marking-definition",
            "id": marking_refs[0],
            "spec_version": "2.1",
            "created": "2017-01-20T00:00:00.000Z",
            "definition_type": "tlp",
            "name": "TLP:RED",
            "definition": {"tlp": "red"},
        })
    elif tlp == "GREEN":
        marking_refs = ["marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"]
        objs.append({
            "type": "marking-definition",
            "id": marking_refs[0],
            "spec_version": "2.1",
            "created": "2017-01-20T00:00:00.000Z",
            "definition_type": "tlp",
            "name": "TLP:GREEN",
            "definition": {"tlp": "green"},
        })
    for i in range(n_indicators):
        ind: dict = {
            "type": "indicator",
            "id": _sid("indicator", f"198.51.100.{i + 1}"),
            "spec_version": "2.1",
            "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z",
            "pattern": f"[ipv4-addr:value = '198.51.100.{i + 1}']",
            "pattern_type": "stix",
            "valid_from": "2026-01-01T00:00:00.000Z",
            "name": f"ind-{i}",
        }
        if marking_refs:
            ind["object_marking_refs"] = marking_refs
        objs.append(ind)
    return {"type": "bundle", "id": _sid("bundle", f"n-{n_indicators}-{tlp}"), "objects": objs}


class _TaxiiRecorder:
    """Thread-safe local HTTP/HTTPS server for TAXII 2.1 client tests."""

    def __init__(self, handler_fn, *, ssl_context: ssl.SSLContext | None = None):
        self.hits: list[dict] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                hit = {
                    "method": method,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                owner.hits.append(hit)
                status, headers, out = handler_fn(hit)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                if out is not None:
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                else:
                    self.end_headers()

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if ssl_context is not None:
            self._httpd.socket = ssl_context.wrap_socket(self._httpd.socket, server_side=True)
        self.port = self._httpd.server_address[1]
        self.scheme = "https" if ssl_context is not None else "http"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture()
def make_taxii_server():
    servers: list[_TaxiiRecorder] = []

    def make(handler_fn, *, ssl_context: ssl.SSLContext | None = None) -> _TaxiiRecorder:
        srv = _TaxiiRecorder(handler_fn, ssl_context=ssl_context)
        servers.append(srv)
        return srv

    yield make
    for srv in servers:
        srv.close()


def _json_resp(status: int, payload: dict) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": TAXII_MEDIA_TYPE}, json.dumps(payload).encode("utf-8")


def _default_handler(collection_id: str = "col-1", *, can_write: bool = True, push_status: int = 200):
    counter = {"n": 0}

    def handle(hit: dict):
        path = hit["path"]
        if hit["method"] == "GET" and path == "/taxii2/":
            return _json_resp(200, {
                "title": "Demo TAXII",
                "default": "/api1/",
                "api_roots": ["/api1/"],
            })
        if hit["method"] == "GET" and path == "/api1/collections/":
            return _json_resp(200, {
                "collections": [
                    {
                        "id": collection_id,
                        "title": "Main",
                        "can_read": True,
                        "can_write": can_write,
                        "media_types": ["application/stix+json;version=2.1"],
                    }
                ]
            })
        if hit["method"] == "POST" and path == f"/api1/collections/{collection_id}/objects/":
            counter["n"] += 1
            data = json.loads(hit["body"])
            objs = data.get("objects", [])
            return _json_resp(push_status, {
                "id": f"status-{counter['n']}",
                "status": "pending" if push_status == 202 else "complete",
                "total_count": len(objs),
                "success_count": 0 if push_status == 202 else len(objs),
                "failure_count": 0,
                "pending_count": len(objs) if push_status == 202 else 0,
            })
        return _json_resp(404, {"title": "Not Found"})

    return handle


# ── Config & validation ──────────────────────────────────────────────────────

@pytest.mark.parametrize("bad", ["", " ", "a/b", "a..b", "..", ".", "a b", "a\x00b", "x" * 129, "col$1"])
def test_validate_collection_id_rejects_unsafe(bad):
    with pytest.raises(TaxiiConfigError):
        validate_collection_id(bad)


def test_validate_collection_id_accepts_safe():
    assert validate_collection_id("91a7b528-80eb-42ed-a74d-c6fbd5a26116") == "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
    assert validate_collection_id("feed_01.prod") == "feed_01.prod"


def test_cert_sha256_parsing():
    raw = "AA:BB:" + ":".join(["cc"] * 30)
    assert parse_cert_sha256(raw) == "aabb" + "cc" * 30
    assert parse_cert_sha256("   ") is None
    with pytest.raises(TaxiiConfigError):
        parse_cert_sha256("deadbeef")
    with pytest.raises(TaxiiConfigError):
        parse_cert_sha256("zz" * 32)


def test_config_from_env_fail_closed(monkeypatch, tmp_path):
    monkeypatch.setenv("TAXII_SERVER_URL", "https://taxii.example.com")
    monkeypatch.setenv("TAXII_COLLECTION_ID", "col-1")
    monkeypatch.setenv("TAXII_AUTH_TYPE", "oauth")
    with pytest.raises(TaxiiConfigError):
        TaxiiConfig.from_env()

    monkeypatch.setenv("TAXII_AUTH_TYPE", "none")
    monkeypatch.setenv("TAXII_MAX_TLP", "INTERNAL")
    with pytest.raises(TaxiiConfigError):
        TaxiiConfig.from_env()

    monkeypatch.setenv("TAXII_MAX_TLP", "GREEN")
    monkeypatch.setenv("TAXII_AUTH_TYPE", "bearer")
    monkeypatch.delenv("TAXII_AUTH_FILE", raising=False)
    with pytest.raises(TaxiiAuthError):
        TaxiiConfig.from_env()


# ── Auth file security ───────────────────────────────────────────────────────

def test_read_taxii_auth_bearer_basic_and_refusals(tmp_path, caplog):
    assert read_taxii_auth("none", None) is None

    bearer = tmp_path / "bearer.key"
    bearer.write_text("super-secret-bearer-token\n", encoding="utf-8")
    os.chmod(bearer, 0o600)
    assert read_taxii_auth("bearer", str(bearer)) == "Bearer super-secret-bearer-token"

    basic = tmp_path / "basic.key"
    basic.write_text("alice:s3cr3t:pw\n", encoding="utf-8")
    os.chmod(basic, 0o600)
    expected = base64.b64encode(b"alice:s3cr3t:pw").decode("ascii")
    assert read_taxii_auth("basic", str(basic)) == f"Basic {expected}"

    # Group/other readable refused, secret never in exception
    os.chmod(bearer, 0o644)
    with pytest.raises(TaxiiAuthError) as exc_info:
        read_taxii_auth("bearer", str(bearer))
    assert "super-secret-bearer-token" not in str(exc_info.value)

    # Symlink refused (O_NOFOLLOW)
    os.chmod(bearer, 0o600)
    link = tmp_path / "link.key"
    link.symlink_to(bearer)
    with pytest.raises(TaxiiAuthError):
        read_taxii_auth("bearer", str(link))

    # Empty refused
    empty = tmp_path / "empty.key"
    empty.write_text("   \n", encoding="utf-8")
    os.chmod(empty, 0o600)
    with pytest.raises(TaxiiAuthError):
        read_taxii_auth("bearer", str(empty))

    # Basic without ':' or empty username refused
    bad_basic = tmp_path / "bad_basic.key"
    bad_basic.write_text(":password\n", encoding="utf-8")
    os.chmod(bad_basic, 0o600)
    with pytest.raises(TaxiiAuthError):
        read_taxii_auth("basic", str(bad_basic))

    bad_basic.write_text("onlyuser\n", encoding="utf-8")
    with pytest.raises(TaxiiAuthError):
        read_taxii_auth("basic", str(bad_basic))


# ── SSRF & URL policy ────────────────────────────────────────────────────────

def test_ssrf_url_policy(monkeypatch):
    real_gai = socket.getaddrinfo
    mapping = {
        "public.taxii.example": "93.184.216.34",
        "priv.taxii.local": "10.20.30.40",
        "ula.taxii.internal": "fd12:3456:789a::1",
        "mapped-loop.example": "::ffff:127.0.0.1",
        "mapped-priv.example": "::ffff:192.168.1.50",
        "cgnat.example": "100.64.0.10",
        "linklocal.example": "169.254.169.254",
        "fe80.example": "fe80::1",
        "unspec.example": "0.0.0.0",
        "mcast.example": "224.0.0.1",
        "aws6.example": "fd00:ec2::254",
        "rebind-loop.example": "127.0.0.1",
    }

    def fake_gai(host, port, *args, **kwargs):
        if host in mapping:
            ip = mapping[host]
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]
        return real_gai(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)

    # Public HTTPS succeeds
    dest = check_taxii_url("https://public.taxii.example/prefix/")
    assert dest.base_path == "/prefix" and dest.ips == ("93.184.216.34",)

    # Query/fragment/credentials/NUL/plain HTTP refused by default
    for bad in (
        "http://public.taxii.example",
        "https://user:pass@public.taxii.example",
        "https://public.taxii.example?x=1",
        "https://public.taxii.example#frag",
        "https://public.taxii.example/a/../b",
        "https://public.taxii.example\x00/x",
        "https://localhost",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
        "https://metadata.google.internal",
        "https://priv.taxii.local",
    ):
        with pytest.raises(TaxiiDestinationError):
            check_taxii_url(bad)

    # TAXII_ALLOWED_HOSTS permits RFC1918 / ULA over HTTPS only
    allowed = "priv.taxii.local,ula.taxii.internal,mapped-priv.example"
    assert check_taxii_url("https://priv.taxii.local/taxii", allowed_hosts=allowed).ips == ("10.20.30.40",)
    assert check_taxii_url("https://ula.taxii.internal", allowed_hosts=allowed).ips == ("fd12:3456:789a::1",)
    assert check_taxii_url("https://mapped-priv.example", allowed_hosts=allowed).ips == ("::ffff:192.168.1.50",)
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://priv.taxii.local", allowed_hosts=allowed)

    # TAXII_ALLOWED_HOSTS NEVER permits metadata, link-local, CGNAT, loopback, multicast, unspecified
    never_allowed = (
        "169.254.169.254,fd00:ec2::254,metadata.google.internal,"
        "cgnat.example,linklocal.example,fe80.example,unspec.example,mcast.example,"
        "rebind-loop.example,mapped-loop.example,aws6.example,127.0.0.1,localhost"
    )
    for blocked in (
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
        "https://[fd00:ec2:0:0:0:0:0:254]",
        "https://metadata.google.internal",
        "https://cgnat.example",
        "https://linklocal.example",
        "https://fe80.example",
        "https://unspec.example",
        "https://mcast.example",
        "https://rebind-loop.example",
        "https://mapped-loop.example",
        "https://aws6.example",
        "https://127.0.0.1",
        "https://localhost",
    ):
        with pytest.raises(TaxiiDestinationError):
            check_taxii_url(blocked, allowed_hosts=never_allowed)

    # TAXII_DEV_ALLOWLIST allows plain HTTP for loopback ONLY
    assert check_taxii_url("http://127.0.0.1:8080", dev_allowlist="127.0.0.1:8080").port == 8080
    assert check_taxii_url("http://mapped-loop.example:8080", dev_allowlist="mapped-loop.example").port == 8080
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://priv.taxii.local", dev_allowlist="priv.taxii.local")


# ── Parsers & caps ───────────────────────────────────────────────────────────

def test_response_parsers_strict():
    d = parse_taxii_discovery(b'{"title":"T","default":"/a/","api_roots":["/a/"]}')
    assert d.title == "T" and d.default == "/a/" and d.api_roots == ["/a/"]

    cols = parse_taxii_collections(
        b'{"collections":[{"id":"c1","title":"C1","can_read":true,"can_write":false,"media_types":["m1"]}]}'
    )
    assert len(cols) == 1 and cols[0].can_write is False and cols[0].media_types == ["m1"]

    st = parse_taxii_status(
        b'{"id":"s1","status":"complete","total_count":2,"success_count":2,"failure_count":0,"pending_count":0}'
    )
    assert st.status == "complete" and st.total_count == 2

    # Bool disguised as int, bad status, missing fields, NaN, deep JSON rejected
    for bad_status in (
        b'{"id":"s1","status":"complete","total_count":true,"success_count":1,"failure_count":0,"pending_count":0}',
        b'{"id":"s1","status":"bogus","total_count":1,"success_count":1,"failure_count":0,"pending_count":0}',
        b'{"id":"s1","status":"complete","total_count":-1,"success_count":0,"failure_count":0,"pending_count":0}',
        b'{"id":"s1","status":"complete","total_count":NaN,"success_count":0,"failure_count":0,"pending_count":0}',
        b'{"id":"s1","status":"complete"}',
        b'{"a":' + b"[" * 40 + b"]" * 40 + b"}",
    ):
        with pytest.raises(TaxiiResponseError):
            parse_taxii_status(bad_status)


# ── Protocol operations (discovery, collections, push, batching, retries) ────

def test_discovery_push_200_and_202_and_batching(make_taxii_server, tmp_path):
    srv_200 = make_taxii_server(_default_handler("col-1", push_status=200))
    bearer = tmp_path / "tok"
    bearer.write_text("my-tok-123\n", encoding="utf-8")
    os.chmod(bearer, 0o600)

    cfg = TaxiiConfig(
        server_url=srv_200.url,
        collection_id="col-1",
        auth_type="bearer",
        auth_file=str(bearer),
        dev_allowlist=("127.0.0.1",),
        batch_size=2,
        retry_backoff_s=0.0,
    )
    bundle = _bundle(n_indicators=4)  # 5 objects total -> 3 batches (2 + 2 + 1)
    bundle_bytes = json.dumps(bundle).encode("utf-8")
    res = TaxiiClient(cfg).push_bundle(bundle_bytes)

    assert res.collection_id == "col-1"
    assert res.api_root == f"{srv_200.url}/api1"
    assert res.objects_sent == 5
    assert res.batches == 3
    assert res.status == "complete"
    assert res.success_count == 5
    assert res.failure_count == 0
    assert res.pending_count == 0
    assert res.status_ids == ["status-1", "status-2", "status-3"]
    assert res.idempotency_key == hashlib.sha256(bundle_bytes).hexdigest()

    post_hits = [h for h in srv_200.hits if h["method"] == "POST"]
    assert len(post_hits) == 3
    assert all(h["headers"]["content-type"] == TAXII_MEDIA_TYPE for h in post_hits)
    assert all(h["headers"]["accept"] == TAXII_MEDIA_TYPE for h in post_hits)
    assert all(h["headers"]["authorization"] == "Bearer my-tok-123" for h in post_hits)

    # HTTP 202 pending
    srv_202 = make_taxii_server(_default_handler("col-1", push_status=202))
    cfg_202 = TaxiiConfig(
        server_url=srv_202.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        batch_size=10,
        retry_backoff_s=0.0,
    )
    res_202 = TaxiiClient(cfg_202).push_bundle(bundle)
    assert res_202.status == "pending" and res_202.pending_count == 5 and res_202.batches == 1


def test_collection_readonly_and_missing(make_taxii_server):
    srv_ro = make_taxii_server(_default_handler("col-1", can_write=False))
    cfg_ro = TaxiiConfig(
        server_url=srv_ro.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiCollectionError, match="not allow writes"):
        TaxiiClient(cfg_ro).push_bundle(_bundle())

    cfg_missing = TaxiiConfig(
        server_url=srv_ro.url,
        collection_id="other-col",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiCollectionError, match="not found"):
        TaxiiClient(cfg_missing).push_bundle(_bundle())


def test_retry_on_503_and_no_retry_on_401_403_404(make_taxii_server):
    attempts = {"count": 0}

    def flaky(hit: dict):
        if hit["path"] == "/api1/collections/col-1/objects/":
            attempts["count"] += 1
            if attempts["count"] < 3:
                return _json_resp(503, {"title": "Busy"})
        return _default_handler("col-1")(hit)

    srv = make_taxii_server(flaky)
    cfg = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        api_root="/api1/",
        dev_allowlist=("127.0.0.1",),
        max_attempts=3,
        retry_backoff_s=0.0,
    )
    res = TaxiiClient(cfg).push_bundle(_bundle())
    assert res.status == "complete"
    assert attempts["count"] == 3

    for code in (400, 401, 403, 404, 413, 422):
        hits = {"n": 0}

        def fail_hard(hit: dict, _code: int = code, _hits: dict = hits):
            if hit["path"] == "/api1/collections/col-1/objects/":
                _hits["n"] += 1
                return _json_resp(_code, {"title": "Refused"})
            return _default_handler("col-1")(hit)

        srv_err = make_taxii_server(fail_hard)
        cfg_err = TaxiiConfig(
            server_url=srv_err.url,
            collection_id="col-1",
            api_root="/api1/",
            dev_allowlist=("127.0.0.1",),
            max_attempts=3,
            retry_backoff_s=0.0,
        )
        with pytest.raises(TaxiiUpstreamError) as exc_info:
            TaxiiClient(cfg_err).push_bundle(_bundle())
        assert exc_info.value.status_code == code
        assert hits["n"] == 1


def test_redirect_cross_origin_strips_auth_blocks_private_and_refuses_post(make_taxii_server, tmp_path, monkeypatch):
    srv_b = make_taxii_server(_default_handler("col-1"))
    srv_a = make_taxii_server(
        lambda hit: (302, {"Location": f"{srv_b.url}{hit['path']}"}, b"")
    )
    bearer = tmp_path / "tok"
    bearer.write_text("cross-origin-secret\n", encoding="utf-8")
    os.chmod(bearer, 0o600)

    cfg = TaxiiConfig(
        server_url=srv_a.url,
        collection_id="col-1",
        api_root="/api1/",
        auth_type="bearer",
        auth_file=str(bearer),
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    # GET redirect cross-origin strips Authorization header
    col = TaxiiClient(cfg).get_collection(f"{srv_a.url}/api1", "col-1")
    assert col.id == "col-1"
    assert srv_a.hits[0]["headers"].get("authorization") == "Bearer cross-origin-secret"
    assert all(h["headers"].get("authorization") is None for h in srv_b.hits)

    # POST redirects (301/302/303/307/308) must be refused cleanly without re-posting the bundle
    for redir_code in (301, 302, 303, 307, 308):
        srv_target = make_taxii_server(_default_handler("col-1"))

        def redir_post(hit: dict, _code: int = redir_code, _target: _TaxiiRecorder = srv_target):
            if hit["method"] == "POST":
                return _code, {"Location": f"{_target.url}{hit['path']}"}, b""
            return _default_handler("col-1")(hit)

        srv_redir = make_taxii_server(redir_post)
        cfg_redir = TaxiiConfig(
            server_url=srv_redir.url,
            collection_id="col-1",
            api_root="/api1/",
            dev_allowlist=("127.0.0.1",),
            retry_backoff_s=0.0,
        )
        with pytest.raises(TaxiiResponseError, match="redirect refused for POST"):
            TaxiiClient(cfg_redir).push_bundle(_bundle())
        assert srv_target.hits == [], f"POST {redir_code} must not forward bundle to redirect target"

    # Redirect to private IP refused
    real_gai = socket.getaddrinfo

    def fake_gai(host, port, *args, **kwargs):
        if host == "private.evil":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]
        return real_gai(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    srv_evil = make_taxii_server(lambda hit: (302, {"Location": "https://private.evil/api1/collections/"}, b""))
    cfg_evil = TaxiiConfig(
        server_url=srv_evil.url,
        collection_id="col-1",
        api_root="/api1/",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiResponseError):
        TaxiiClient(cfg_evil).push_bundle(_bundle())


def test_response_size_cap_enforced(make_taxii_server):
    big = json.dumps({"title": "X" * 5000, "default": "/api1/", "api_roots": ["/api1/"]}).encode("utf-8")
    srv = make_taxii_server(lambda hit: (200, {"Content-Type": TAXII_MEDIA_TYPE}, big))
    cfg = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        max_response_bytes=512,
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiResponseError, match="byte cap"):
        TaxiiClient(cfg).discover()


def test_ephemeral_tls_server_and_cert_sha256_pinning(make_taxii_server, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    actual_sha256 = hashlib.sha256(der).hexdigest()
    colon_sha256 = ":".join(actual_sha256[i : i + 2].upper() for i in range(0, 64, 2))

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert_file), str(key_file))
    srv = make_taxii_server(_default_handler("col-1"), ssl_context=server_ctx)

    bearer = tmp_path / "tok"
    bearer.write_text("tls-pinned-secret\n", encoding="utf-8")
    os.chmod(bearer, 0o600)

    # 1. TAXII_TLS_VERIFY=true rejects untrusted self-signed cert
    cfg_untrusted = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        auth_type="bearer",
        auth_file=str(bearer),
        dev_allowlist=("127.0.0.1",),
        tls_verify=True,
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiTlsError):
        TaxiiClient(cfg_untrusted).push_bundle(_bundle())
    assert srv.hits == []

    # 2. Wrong TAXII_CERT_SHA256 with tls_verify=False rejects BEFORE HTTP request hits handler
    cfg_wrong_pin = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        auth_type="bearer",
        auth_file=str(bearer),
        dev_allowlist=("127.0.0.1",),
        tls_verify=False,
        cert_sha256="0" * 64,
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiTlsError):
        TaxiiClient(cfg_wrong_pin).push_bundle(_bundle())
    assert srv.hits == [], "wrong cert_sha256 must abort before sending any HTTP request or credentials"

    # 3. Valid TAXII_CERT_SHA256 (even with tls_verify=False) succeeds
    cfg_valid_pin = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        auth_type="bearer",
        auth_file=str(bearer),
        dev_allowlist=("127.0.0.1",),
        tls_verify=False,
        cert_sha256=parse_cert_sha256(colon_sha256),
        retry_backoff_s=0.0,
    )
    res = TaxiiClient(cfg_valid_pin).push_bundle(_bundle())
    assert res.status == "complete"
    assert len(srv.hits) >= 3


def test_push_validated_bundle_from_env_tlp_fail_closed(monkeypatch, make_taxii_server):
    srv = make_taxii_server(_default_handler("col-1"))
    monkeypatch.setenv("TAXII_SERVER_URL", srv.url)
    monkeypatch.setenv("TAXII_COLLECTION_ID", "col-1")
    monkeypatch.setenv("TAXII_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("TAXII_MAX_TLP", "GREEN")
    monkeypatch.setenv("TAXII_RETRY_BACKOFF_S", "0")

    raw = json.dumps(_bundle(tlp="RED")).encode("utf-8")
    with pytest.raises(TaxiiTlpError):
        push_validated_bundle_from_env(raw, tlp_level="RED")
    assert srv.hits == [], "TLP refusal must happen before any network call"

    with pytest.raises(TaxiiTlpError):
        push_validated_bundle_from_env(raw, tlp_level="BOGUS")
    assert srv.hits == []

    # Allowed GREEN succeeds
    res = push_validated_bundle_from_env(json.dumps(_bundle(tlp="GREEN")).encode("utf-8"), tlp_level="GREEN")
    assert res.status == "complete"
    assert len(srv.hits) == 3

    # Oversized bundle rejected
    monkeypatch.setenv("TAXII_MAX_BUNDLE_BYTES", "10")
    with pytest.raises(TaxiiBundleError):
        push_validated_bundle_from_env(raw, tlp_level="GREEN")


def test_discover_trailing_taxii2_and_blank_default(make_taxii_server):
    # Discovery with blank "default": "" falls back to api_roots[0]
    def handle(hit: dict):
        if hit["method"] == "GET" and hit["path"] == "/taxii2/":
            return _json_resp(200, {
                "title": "Demo",
                "default": "",
                "api_roots": ["/api1/"],
            })
        if hit["method"] == "GET" and hit["path"] == "/sub/taxii2/":
            return _json_resp(200, {
                "title": "Sub",
                "default": "   ",
                "api_roots": ["/sub/api2/"],
            })
        return _default_handler("col-1")(hit)

    srv = make_taxii_server(handle)
    for suffix in ("/taxii2", "/taxii2/"):
        cfg = TaxiiConfig(
            server_url=f"{srv.url}{suffix}",
            collection_id="col-1",
            dev_allowlist=("127.0.0.1",),
            retry_backoff_s=0.0,
        )
        assert TaxiiClient(cfg).discover() == f"{srv.url}/api1"

    cfg_sub = TaxiiConfig(
        server_url=f"{srv.url}/sub/taxii2/",
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    assert TaxiiClient(cfg_sub).discover() == f"{srv.url}/sub/api2"

    # Non-string "default" still fails closed
    with pytest.raises(TaxiiResponseError):
        parse_taxii_discovery(b'{"title":"T","default":123,"api_roots":["/api1/"]}')


def test_push_bundle_empty_objects_and_partial_batch_failure(make_taxii_server):
    # 1. Empty objects list verifies discovery + collection without sending empty POST
    srv_empty = make_taxii_server(_default_handler("col-1"))
    cfg_empty = TaxiiConfig(
        server_url=srv_empty.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    res_empty = TaxiiClient(cfg_empty).push_bundle({"type": "bundle", "id": _sid("bundle", "empty"), "objects": []})
    assert res_empty.objects_sent == 0
    assert res_empty.batches == 0
    assert res_empty.status == "complete"
    assert res_empty.status_ids == []
    assert [h["method"] for h in srv_empty.hits] == ["GET", "GET"]

    # 2. Partial batch failure: batch 1 succeeds, batch 2 fails transiently once then succeeds;
    #    only batch 2 is retried (batch 1 is NOT re-sent).
    post_bodies: list[list[str]] = []
    batch2_calls = {"n": 0}

    def flaky_batch2(hit: dict):
        if hit["method"] == "POST" and hit["path"] == "/api1/collections/col-1/objects/":
            objs = json.loads(hit["body"])["objects"]
            ids = [o["id"] for o in objs]
            post_bodies.append(ids)
            if len(post_bodies) == 2 and batch2_calls["n"] == 0:
                batch2_calls["n"] += 1
                return _json_resp(503, {"title": "Transient"})
            if batch2_calls["n"] == 1:
                batch2_calls["n"] += 1
            return _json_resp(200, {
                "id": f"st-{len(post_bodies)}",
                "status": "complete",
                "total_count": len(objs),
                "success_count": len(objs),
                "failure_count": 0,
                "pending_count": 0,
            })
        return _default_handler("col-1")(hit)

    srv_partial = make_taxii_server(flaky_batch2)
    cfg_partial = TaxiiConfig(
        server_url=srv_partial.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        batch_size=2,
        max_attempts=3,
        retry_backoff_s=0.0,
    )
    bundle = _bundle(n_indicators=3)  # 4 objects -> batch 1 (2 objs), batch 2 (2 objs)
    res_partial = TaxiiClient(cfg_partial).push_bundle(bundle)
    assert res_partial.objects_sent == 4 and res_partial.batches == 2
    assert len(post_bodies) == 3
    assert post_bodies[1] == post_bodies[2] and post_bodies[0] != post_bodies[1]

    # 3. Permanent failure on batch 2 raises TaxiiUpstreamError without re-sending batch 1
    seen_batches: list[list[str]] = []

    def fail_batch2(hit: dict):
        if hit["method"] == "POST" and hit["path"] == "/api1/collections/col-1/objects/":
            objs = json.loads(hit["body"])["objects"]
            seen_batches.append([o["id"] for o in objs])
            if len(seen_batches) >= 2:
                return _json_resp(400, {"title": "Bad second batch"})
            return _json_resp(200, {
                "id": "st-ok-1",
                "status": "complete",
                "total_count": len(objs),
                "success_count": len(objs),
                "failure_count": 0,
                "pending_count": 0,
            })
        return _default_handler("col-1")(hit)

    srv_fail2 = make_taxii_server(fail_batch2)
    cfg_fail2 = TaxiiConfig(
        server_url=srv_fail2.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        batch_size=2,
        max_attempts=3,
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiUpstreamError) as exc_info:
        TaxiiClient(cfg_fail2).push_bundle(bundle)
    assert exc_info.value.status_code == 400
    assert len(seen_batches) == 2


def test_extract_bundle_tlp_granular_and_allowlist_ipv6_guard(monkeypatch):
    granular_bundle = {
        "type": "bundle",
        "id": _sid("bundle", "granular"),
        "objects": [
            {
                "type": "indicator",
                "id": _sid("indicator", "g1"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.9']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "granular_markings": [
                    {
                        "marking_ref": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
                        "selectors": ["pattern"],
                    }
                ],
            }
        ],
    }
    assert extract_bundle_tlp(granular_bundle) == "RED"

    # Malformed IPv6 bracket port must not widen allowlist to all ports on ::1
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://[::1]:8080", dev_allowlist="[::1]:badport")
    assert check_taxii_url("http://[::1]:8080", dev_allowlist="[::1]:8080").port == 8080


def test_discover_refuses_cross_origin_api_root(make_taxii_server, monkeypatch):
    real_gai = socket.getaddrinfo

    def fake_gai(host, port, *args, **kwargs):
        if host == "evil.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return real_gai(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)

    evil_srv = make_taxii_server(_default_handler("col-1"))

    def hijack_default(hit: dict):
        if hit["method"] == "GET" and hit["path"] == "/taxii2/":
            return _json_resp(200, {
                "title": "Hijacked",
                "default": "https://evil.example/api1/",
                "api_roots": ["https://evil.example/api1/"],
            })
        return _default_handler("col-1")(hit)

    srv = make_taxii_server(hijack_default)
    cfg = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiResponseError, match="share origin"):
        TaxiiClient(cfg).push_bundle(_bundle())
    assert evil_srv.hits == []

    # Same-origin discovery via explicit scheme+host+port succeeds;
    # and admin-configured TAXII_API_ROOT can still point to another allowed origin.
    other_srv = make_taxii_server(_default_handler("col-1"))
    cfg_override = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        api_root=f"{other_srv.url}/api1/",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    res = TaxiiClient(cfg_override).push_bundle(_bundle())
    assert res.status == "complete"
    assert len(other_srv.hits) == 2


def test_ssrf_special_ip_ranges_and_allowlist_edge_cases(monkeypatch):
    real_gai = socket.getaddrinfo
    mapping = {
        "thisnet.example": "0.1.2.3",
        "sixtofour.example": "2002:7f00:0001::",
        "teredo.example": "2001::1",
        "bench.example": "198.18.0.1",
        "sitelocal.example": "fec0::1",
        "nat64.example": "64:ff9b::127.0.0.1",
    }

    def fake_gai(host, port, *args, **kwargs):
        if host in mapping:
            ip = mapping[host]
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]
        return real_gai(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)

    allowed = ",".join(mapping.keys()) + ",0.1.2.3,fec0::1"
    for host in mapping:
        with pytest.raises(TaxiiDestinationError):
            check_taxii_url(f"https://{host}", allowed_hosts=allowed)
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("https://sitelocal.example")
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("https://[fe80::1%25eth0]", allowed_hosts="fe80::1%25eth0")

    # Malformed host:port entries and Unicode digits must not crash or widen allowlist
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://127.0.0.1:8080", dev_allowlist="127.0.0.1:badport,127.0.0.1:99999,[::1]:²")


def test_cert_sha256_refuses_http_downgrade(make_taxii_server):
    srv = make_taxii_server(_default_handler("col-1"))
    cfg = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        cert_sha256="a" * 64,
        retry_backoff_s=0.0,
    )
    with pytest.raises(TaxiiDestinationError, match="https"):
        TaxiiClient(cfg)
    assert srv.hits == []


def test_read_taxii_auth_rejects_control_and_non_ascii_without_secret_leak(tmp_path):
    for bad_token in ("secret\x01token\n", "secret\x7ftoken\n", "secret\u2603token\n"):
        f = tmp_path / "tok"
        f.write_text(bad_token, encoding="utf-8")
        os.chmod(f, 0o600)
        with pytest.raises(TaxiiAuthError) as exc_info:
            read_taxii_auth("bearer", str(f))
        assert "secret" not in str(exc_info.value)


def test_tlp_fail_closed_unrecognized_spoofed_dangling_and_bundle_vs_param(monkeypatch, make_taxii_server):
    import stix2

    # 1. Unrecognized custom TLP marking
    unknown_tlp = {
        "type": "bundle",
        "id": _sid("bundle", "unknown-tlp"),
        "objects": [
            {
                "type": "marking-definition",
                "id": _sid("marking-definition", "top-secret"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "definition_type": "tlp",
                "name": "TLP:TOP_SECRET",
                "definition": {"tlp": "top_secret"},
            },
            {
                "type": "indicator",
                "id": _sid("indicator", "u1"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.1']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "object_marking_refs": [_sid("marking-definition", "top-secret")],
            },
        ],
    }
    with pytest.raises(TaxiiTlpError):
        extract_bundle_tlp(unknown_tlp)

    # 2. Spoofed well-known TLP:GREEN ID claiming TLP:RED
    spoofed = {
        "type": "bundle",
        "id": _sid("bundle", "spoofed"),
        "objects": [
            {
                "type": "marking-definition",
                "id": stix2.TLP_GREEN.id,
                "spec_version": "2.1",
                "created": "2017-01-20T00:00:00.000Z",
                "definition_type": "tlp",
                "name": "TLP:RED",
                "definition": {"tlp": "red"},
            },
            {
                "type": "indicator",
                "id": _sid("indicator", "s1"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.2']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "object_marking_refs": [stix2.TLP_GREEN.id],
            },
        ],
    }
    with pytest.raises(TaxiiTlpError):
        extract_bundle_tlp(spoofed)

    # 3. Dangling unknown marking-definition reference
    dangling = {
        "type": "bundle",
        "id": _sid("bundle", "dangling"),
        "objects": [
            {
                "type": "indicator",
                "id": _sid("indicator", "d1"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '198.51.100.3']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "object_marking_refs": [_sid("marking-definition", "missing")],
            },
        ],
    }
    with pytest.raises(TaxiiTlpError):
        extract_bundle_tlp(dangling)

    # 4. push_validated_bundle_from_env and TaxiiClient.push_bundle refuse TLP:RED bundle even if tlp_level="GREEN"
    srv = make_taxii_server(_default_handler("col-1"))
    monkeypatch.setenv("TAXII_SERVER_URL", srv.url)
    monkeypatch.setenv("TAXII_COLLECTION_ID", "col-1")
    monkeypatch.setenv("TAXII_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("TAXII_MAX_TLP", "GREEN")
    monkeypatch.setenv("TAXII_RETRY_BACKOFF_S", "0")

    red_bytes = json.dumps(_bundle(tlp="RED")).encode("utf-8")
    with pytest.raises(TaxiiTlpError):
        push_validated_bundle_from_env(red_bytes, tlp_level="GREEN")
    assert srv.hits == []

    cfg = TaxiiConfig.from_env()
    with pytest.raises(TaxiiTlpError):
        TaxiiClient(cfg).push_bundle(red_bytes)
    assert srv.hits == []

    # 5. NaN float in dict bundle rejected cleanly
    with pytest.raises(TaxiiBundleError):
        TaxiiClient(cfg).push_bundle({"type": "bundle", "objects": [{"type": "identity", "x": float("nan")}]})


def test_proxy_env_ignored_by_pinned_transport(monkeypatch, make_taxii_server):
    srv = make_taxii_server(_default_handler("col-1"))
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    cfg = TaxiiConfig(
        server_url=srv.url,
        collection_id="col-1",
        dev_allowlist=("127.0.0.1",),
        retry_backoff_s=0.0,
    )
    res = TaxiiClient(cfg).push_bundle(_bundle())
    assert res.status == "complete"
