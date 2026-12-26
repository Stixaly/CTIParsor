"""#1553: a destination that sends its answer slowly is cut off, headers and body each
within the configured timeout; a socket timeout alone starts again at every byte.  The cut
is never taken for a lost connection, after which the request would be sent a second time."""
# ruff: noqa: F811 - dev_allowlist is the fixture of
# tests/test_opencti_export.py, imported below and used as arguments here
from __future__ import annotations

import datetime
import ipaddress
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from api.opencti_client import OpenCTIClient, ResponseError
from api.taxii_client import TaxiiClient, TaxiiConfig, TaxiiResponseError
from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    _tiny_bundle,
    dev_allowlist,
)

ANSWER = b'{"data":{"stixDomainObjectAdd":{"id":"ok-1"}}}'
COLLECTIONS = b'{"collections":[{"id":"col-1","title":"t","can_read":true,"can_write":true}]}'
TOO_LATE = "did not arrive within 1 s"


class _SlowPost(BaseHTTPRequestHandler):
    """Answers a GET at once and a POST one byte every 0.2 s: each read gets through the
    1 s socket timeout, so only a limit on the whole can stop it (it takes about 10 s)."""

    protocol_version = "HTTP/1.1"
    server: _Server

    def log_message(self, *args):
        return

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/taxii+json;version=2.1")
        self.send_header("Content-Length", str(len(COLLECTIONS)))
        self.end_headers()
        self.wfile.write(COLLECTIONS)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.posts += 1
        if self.server.slow == "headers":
            self._trickle([b"HTTP/1.1 200 OK\r\nX-Slow: ", *[b"a"] * 60])
            return
        pieces = [ANSWER[i:i + 1] for i in range(len(ANSWER))]
        self.send_response(200)
        if self.server.slow == "chunked":
            self.send_header("Transfer-Encoding", "chunked")
            pieces = [b"1\r\n" + piece + b"\r\n" for piece in pieces]
        else:
            self.send_header("Content-Length", str(len(ANSWER)))
        if self.server.slow == "closed":
            self.send_header("Connection", "close")
        self.end_headers()
        self._trickle(pieces)

    def _trickle(self, pieces):
        for piece in pieces:
            try:
                self.wfile.write(piece)
                self.wfile.flush()
            except OSError:
                return
            time.sleep(0.2)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    slow = "body"
    posts = 0

    def handle_error(self, request, client_address):
        return


@pytest.fixture()
def slow_server():
    servers: list[_Server] = []

    def start(slow: str, context: ssl.SSLContext | None = None) -> _Server:
        server = _Server(("127.0.0.1", 0), _SlowPost)
        server.slow = slow
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def certificate(tmp_path):
    """A self-signed certificate for 127.0.0.1: (path of the certificate, server context)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return cert_path, context


def _taxii(url: str) -> TaxiiClient:
    return TaxiiClient(TaxiiConfig(server_url=url, collection_id="col-1", api_root="/api1/",
                                   dev_allowlist=("127.0.0.1",), retry_backoff_s=0.0,
                                   timeout_s=1, tls_verify=False))


@pytest.mark.parametrize("slow", ["headers", "body", "closed", "chunked"])
def test_a_slow_opencti_answer_is_cut_off(dev_allowlist, slow_server, slow):
    server = slow_server(slow)
    client = OpenCTIClient(f"http://127.0.0.1:{server.server_address[1]}", token="t",
                           timeout_s=1, max_response_bytes=10_000)
    started = time.monotonic()
    with pytest.raises(ResponseError, match=TOO_LATE):
        client.push_bundle(_tiny_bundle())
    assert time.monotonic() - started < 6
    assert server.posts == 1


def test_a_slow_opencti_answer_over_tls_is_cut_off(dev_allowlist, slow_server, certificate):
    cert_path, context = certificate
    server = slow_server("body", context)
    client = OpenCTIClient(f"https://127.0.0.1:{server.server_address[1]}", token="t",
                           timeout_s=1, max_response_bytes=10_000)
    client._ssl_context = ssl.create_default_context(cafile=str(cert_path))
    with pytest.raises(ResponseError, match=TOO_LATE):
        client.push_bundle(_tiny_bundle())
    assert server.posts == 1


@pytest.mark.parametrize("slow, tls", [
    ("headers", False), ("body", False), ("chunked", False), ("body", True),
])
def test_a_slow_taxii_answer_does_not_send_the_bundle_again(slow_server, certificate, slow, tls):
    server = slow_server(slow, certificate[1] if tls else None)
    url = f"{'https' if tls else 'http'}://127.0.0.1:{server.server_address[1]}"
    with pytest.raises(TaxiiResponseError, match=TOO_LATE):
        _taxii(url).push_bundle(_tiny_bundle())
    assert server.posts == 1
