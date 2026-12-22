"""Issue #1044 (sous-tâche #1023-d) : ADR-0145 et tests d'interop TAXII 2.1.

Partie unitaire (tourne partout, sans docker ni réseau) : la découverte
(default / api_roots[0] / override TAXII_API_ROOT / refus cross-origin),
l'idempotence (même bundle -> même clé et mêmes objets (id, modified) au
re-push), les refus hors allowlist (SSRF), et les nouveaux parseurs et
méthodes de relecture d'`api/taxii_client.py` (`parse_taxii_objects`,
`get_objects`, `get_status`).

Partie intégration (skip propre quand docker ou la pile de test manque) :
- medallion, le serveur TAXII 2.1 de référence OASIS (cti-taxii-server) épinglé
  par digest dans `docker/opencti-test/compose.yaml` : push d'un bundle de test
  vers la collection read+write, relecture et comparaison, re-push identique
  sans doublon, push d'une version `modified` du même objet ;
- l'endpoint TAXII 2.1 d'OpenCTI de la même compose : création d'une collection
  d'ingestion via GraphQL, push, polling du statut jusqu'à `complete`,
  vérification de l'indicateur ingéré, puis nettoyage.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from api.taxii_client import (
    TAXII_MEDIA_TYPE,
    TaxiiClient,
    TaxiiConfig,
    TaxiiDestinationError,
    TaxiiResponseError,
    check_taxii_url,
    parse_taxii_objects,
)

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker" / "opencti-test" / "compose.yaml"

MEDALLION_URL = "http://localhost:5000"
MEDALLION_PROJECT = "ctiparsor-taxii-interop"
# Baked into the image's default_data.json / users.json (see compose.yaml).
MEDALLION_COLLECTION = "365fed99-08fa-fdcd-a1b3-fb247eb41d01"
MEDALLION_AUTH = "admin:Password0"

OPENCTI_URL = "http://localhost:4000"
OPENCTI_CONTAINER = "ctiparsor-opencti-test-opencti-1"

GREEN_MARKING = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"


# ── Petits utilitaires ────────────────────────────────────────────────────────


def _bundle(tag: str) -> dict:
    """A small STIX 2.1 bundle, TLP:GREEN, with ids unique to this run."""
    ns = uuid.uuid5(uuid.NAMESPACE_URL, f"ctiparsor-1044/{tag}/{uuid.uuid4()}")

    def sid(kind: str, name: str) -> str:
        return f"{kind}--{uuid.uuid5(ns, name)}"

    run = str(uuid.uuid4())[:8]
    # No marking-definition object in the bundle: only the well-known TLP:GREEN
    # id in object_marking_refs (extract_bundle_tlp resolves it), because
    # medallion refuses to re-add an existing marking-definition version.
    return {
        "type": "bundle",
        "id": sid("bundle", "interop"),
        "objects": [
            {
                "type": "identity",
                "id": sid("identity", "ctiparsor"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "name": "CTIParsor",
                "identity_class": "organization",
                "object_marking_refs": [GREEN_MARKING],
            },
            {
                "type": "indicator",
                "id": sid("indicator", "203.0.113.7"),
                "spec_version": "2.1",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "pattern": "[ipv4-addr:value = '203.0.113.7']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "name": f"interop-1044-{run}",
                "object_marking_refs": [GREEN_MARKING],
            },
        ],
    }


def _auth_file(tmp_path: Path, content: str) -> str:
    p = tmp_path / "taxii-auth"
    p.write_text(content + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    return str(p)


def _client(server_url: str, collection_id: str, tmp_path: Path, *, auth: str, auth_type: str) -> TaxiiClient:
    cfg = TaxiiConfig(
        server_url=server_url,
        collection_id=collection_id,
        auth_type=auth_type,
        auth_file=_auth_file(tmp_path, auth),
        dev_allowlist=("localhost", "127.0.0.1"),
        max_tlp="GREEN",
        retry_backoff_s=0.0,
        timeout_s=60.0,
        max_attempts=2,
    )
    return TaxiiClient(cfg)


class _Recorder:
    """Minimal in-process HTTP server recording every hit (unit tests)."""

    def __init__(self, handler):
        self.hits: list[dict] = []
        owner = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def _handle(self, method: str) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                hit = {
                    "method": method,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                owner.hits.append(hit)
                status, headers, out = handler(hit)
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

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def make_server():
    servers: list[_Recorder] = []

    def make(handler) -> _Recorder:
        srv = _Recorder(handler)
        servers.append(srv)
        return srv

    yield make
    for srv in servers:
        srv.close()


def _json(status: int, payload: dict):
    return status, {"Content-Type": TAXII_MEDIA_TYPE}, json.dumps(payload).encode("utf-8")


def _store_handler(store: dict, collection_id: str = "col-1", discovery_default: str | None = "/api1/"):
    """A mock TAXII 2.1 server that actually stores pushed objects (dedup by id+modified)."""

    def handle(hit: dict):
        path = hit["path"]
        if hit["method"] == "GET" and path == "/taxii2/":
            payload = {"title": "mock", "api_roots": [discovery_default or "/api1/"]}
            if discovery_default is not None:
                payload["default"] = discovery_default
            return _json(200, payload)
        if hit["method"] == "GET" and path == "/api1/collections/":
            return _json(200, {"collections": [{
                "id": collection_id, "title": "c", "can_read": True, "can_write": True,
                "media_types": ["application/stix+json;version=2.1"],
            }]})
        if hit["method"] == "GET" and path.startswith(f"/api1/collections/{collection_id}/objects/"):
            return _json(200, {"objects": list(store.values()), "more": False})
        if hit["method"] == "POST" and path == f"/api1/collections/{collection_id}/objects/":
            objs = json.loads(hit["body"]).get("objects", [])
            for o in objs:
                store[f"{o['id']}|{o.get('modified', o.get('created'))}"] = o
            return _json(200, {
                "id": f"st-{len(store)}", "status": "complete", "total_count": len(objs),
                "success_count": len(objs), "failure_count": 0, "pending_count": 0,
            })
        if hit["method"] == "GET" and path.startswith("/api1/status/"):
            sid = path.rsplit("/", 2)[-2]
            return _json(200, {
                "id": sid, "status": "complete", "total_count": 1,
                "success_count": 1, "failure_count": 0, "pending_count": 0,
            })
        return _json(404, {"title": "Not Found"})

    return handle


# ── Unitaire : découverte ───────────────────────────────────────────────────


def test_discovery_uses_default_api_root(make_server, tmp_path):
    srv = make_server(_store_handler({}))
    client = _client(srv.url, "col-1", tmp_path, auth="u:p", auth_type="basic")
    assert client.discover() == f"{srv.url}/api1"


def test_discovery_falls_back_to_first_api_root(make_server, tmp_path):
    def handle(hit):
        if hit["path"] == "/taxii2/":
            return _json(200, {"title": "mock", "api_roots": ["/r1/", "/r2/"]})
        return _store_handler({})(hit)

    srv = make_server(handle)
    client = _client(srv.url, "col-1", tmp_path, auth="u:p", auth_type="basic")
    assert client.discover() == f"{srv.url}/r1"


def test_configured_api_root_skips_discovery(make_server, tmp_path):
    srv = make_server(_store_handler({}))
    cfg = TaxiiConfig(
        server_url=srv.url, collection_id="col-1", api_root="/fixed/",
        auth_type="none", dev_allowlist=("127.0.0.1",), retry_backoff_s=0.0,
    )
    client = TaxiiClient(cfg)
    assert client.discover() == f"{srv.url}/fixed"
    assert not any(h["path"] == "/taxii2/" for h in srv.hits)


def test_discovery_cross_origin_api_root_refused(make_server, tmp_path):
    def handle(hit):
        if hit["path"] == "/taxii2/":
            return _json(200, {"title": "mock", "default": "http://127.0.0.1:9/evil/", "api_roots": []})
        return _store_handler({})(hit)

    srv = make_server(handle)
    client = _client(srv.url, "col-1", tmp_path, auth="u:p", auth_type="basic")
    with pytest.raises(TaxiiResponseError, match="cross-origin|refused|share origin"):
        client.discover()


# ── Unitaire : idempotence ───────────────────────────────────────────────────


def test_repush_sends_identical_objects_and_same_key(make_server, tmp_path):
    store: dict = {}
    srv = make_server(_store_handler(store))
    client = _client(srv.url, "col-1", tmp_path, auth="u:p", auth_type="basic")
    bundle = _bundle("unit")

    r1 = client.push_bundle(bundle)
    r2 = client.push_bundle(bundle)
    assert r1.idempotency_key == r2.idempotency_key
    assert r1.objects_sent == r2.objects_sent == len(bundle["objects"])

    posts = [h for h in srv.hits if h["method"] == "POST"]
    assert len(posts) == 2
    # same objects, byte-identical bodies: a compliant server dedups/versions them
    assert posts[0]["body"] == posts[1]["body"]
    sent_ids = {o["id"] for o in bundle["objects"]}
    assert {o["id"] for o in store.values()} == sent_ids  # no duplicate stored

    other = _bundle("unit")
    r3 = client.push_bundle(other)
    assert r3.idempotency_key != r1.idempotency_key


def test_idempotency_key_is_content_addressed(make_server, tmp_path):
    import hashlib

    srv = make_server(_store_handler({}))
    client = _client(srv.url, "col-1", tmp_path, auth="u:p", auth_type="basic")
    raw = json.dumps(_bundle("unit")).encode("utf-8")
    r_bytes = client.push_bundle(raw)
    assert r_bytes.idempotency_key == hashlib.sha256(raw).hexdigest()


# ── Unitaire : refus hors allowlist ─────────────────────────────────────────


def test_outside_allowlist_refusals(monkeypatch):
    real_gai = socket.getaddrinfo
    mapping = {"priv.example": "10.1.2.3", "pub.example": "93.184.216.34"}

    def fake_gai(host, port, *args, **kwargs):
        if host in mapping:
            ip = mapping[host]
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]
        return real_gai(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)

    # RFC1918 sans TAXII_ALLOWED_HOSTS : refusé
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("https://priv.example/")
    # http hors boucle loopback : refusé même pour un hôte public
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://pub.example/")
    # loopback sans TAXII_DEV_ALLOWLIST : refusé
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://127.0.0.1:5000/")
    # métadonnées cloud : jamais
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("https://169.254.169.254/")
    # allowlist : RFC1918 autorisé en https seulement
    assert check_taxii_url("https://priv.example/", allowed_hosts="priv.example").ips == ("10.1.2.3",)
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://priv.example/", allowed_hosts="priv.example")
    # dev allowlist : http loopback uniquement
    assert check_taxii_url("http://127.0.0.1:5000", dev_allowlist="127.0.0.1").port == 5000
    with pytest.raises(TaxiiDestinationError):
        check_taxii_url("http://pub.example/", dev_allowlist="pub.example")


# ── Unitaire : parseur de relecture + get_objects / get_status ──────────────


def test_parse_taxii_objects_envelope_bundle_and_refusals():
    objs, more, nxt = parse_taxii_objects(b'{"objects": [{"id": "x"}], "more": true, "next": "c2"}')
    assert objs == [{"id": "x"}] and more is True and nxt == "c2"
    objs, more, nxt = parse_taxii_objects(b'{"type": "bundle", "objects": []}')
    assert objs == [] and more is False and nxt is None
    for bad in (
        b'{"objects": "x"}', b'{"objects": [1]}', b'{"objects": [], "more": "yes"}',
        b'{"objects": [], "next": ""}', b'{"objects": [], "more": true}', b"[1]", b"42",
    ):
        with pytest.raises(TaxiiResponseError):
            parse_taxii_objects(bad)


def test_get_objects_paginates_and_get_status(make_server, tmp_path):
    def handle(hit):
        path = hit["path"]
        if path == "/taxii2/":
            return _json(200, {"title": "mock", "default": "/api1/", "api_roots": ["/api1/"]})
        if path == "/api1/collections/":
            return _json(200, {"collections": [{
                "id": "col-1", "title": "c", "can_read": True, "can_write": True,
                "media_types": ["application/stix+json;version=2.1"],
            }]})
        if path.startswith("/api1/collections/col-1/objects/"):
            if "next=c2" in path:
                return _json(200, {"objects": [{"id": "o2"}], "more": False})
            return _json(200, {"objects": [{"id": "o1"}], "more": True, "next": "c2"})
        if path == "/api1/status/st-1/":
            return _json(200, {"id": "st-1", "status": "complete", "total_count": 2,
                               "success_count": 2, "failure_count": 0, "pending_count": 0})
        return _json(404, {"title": "Not Found"})

    srv = make_server(handle)
    client = _client(srv.url, "col-1", tmp_path, auth="u:p", auth_type="basic")
    root = client.discover()
    objs = client.get_objects(root, "col-1")
    assert [o["id"] for o in objs] == ["o1", "o2"]
    st = client.get_status(root, "st-1")
    assert st.status == "complete" and st.success_count == 2
    with pytest.raises(TaxiiResponseError):
        client.get_status(root, "bad id/")


# ── Intégration : medallion (OASIS cti-taxii-server, digest-épinglé) ─────────


def _run(cmd: list[str], timeout: float = 60, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return _run(["docker", "ps"], timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _wsl_path(p: Path) -> str:
    s = str(p).replace("\\", "/")
    if s.startswith("/mnt/"):
        return s
    if len(s) > 2 and s[1] == ":":
        return "/mnt/" + s[0].lower() + s[2:]
    return s


def _basic(cred: str) -> str:
    return "Basic " + base64.b64encode(cred.encode("utf-8")).decode("ascii")


def _taxii_probe(base_url: str, auth_header: str | None = None):
    req = urllib.request.Request(base_url.rstrip("/") + "/taxii2/")
    req.add_header("Accept", TAXII_MEDIA_TYPE)
    if auth_header:
        req.add_header("Authorization", auth_header)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {"http_status": e.code}
    except (OSError, ValueError):
        return None


@pytest.fixture()
def medallion():
    """A running medallion from docker/opencti-test/compose.yaml, or skip."""
    if not _docker_ok():
        pytest.skip("docker indisponible")
    disc = _taxii_probe(MEDALLION_URL, _basic(MEDALLION_AUTH))
    if disc is None or "api_roots" not in disc:
        env = dict(os.environ)
        for var in (
            "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "OPENCTI_ADMIN_EMAIL",
            "OPENCTI_ADMIN_PASSWORD", "OPENCTI_ADMIN_TOKEN", "OPENCTI_ENCRYPTION_KEY",
            "OPENCTI_HEALTHCHECK_ACCESS_KEY", "RABBITMQ_DEFAULT_USER", "RABBITMQ_DEFAULT_PASS",
        ):
            env.setdefault(var, "unused")  # only the OpenCTI services read them
        try:
            r = _run(
                ["docker", "compose", "-f", _wsl_path(COMPOSE), "-p", MEDALLION_PROJECT, "up", "-d", "medallion"],
                timeout=300, env=env,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            pytest.skip(f"medallion non démarrable: {exc}")
        if r.returncode != 0:
            pytest.skip(f"medallion indisponible (port 5000 pris ?): {r.stderr.strip()[:200]}")
        for _ in range(45):
            disc = _taxii_probe(MEDALLION_URL, _basic(MEDALLION_AUTH))
            if disc is not None and "api_roots" in disc:
                break
            time.sleep(2)
        if disc is None or "api_roots" not in disc:
            pytest.skip("medallion ne répond pas sur 127.0.0.1:5000/taxii2/")
        yield disc
        _run(["docker", "compose", "-f", _wsl_path(COMPOSE), "-p", MEDALLION_PROJECT, "down"], timeout=120)
    else:
        yield disc  # déjà démarré à la main : on ne touche pas à son cycle de vie


def test_medallion_push_readback_and_idempotence(medallion, tmp_path):
    bundle = _bundle("medallion")
    sent_ids = {o["id"] for o in bundle["objects"]}
    client = _client(MEDALLION_URL, MEDALLION_COLLECTION, tmp_path, auth=MEDALLION_AUTH, auth_type="basic")

    root = client.discover()
    assert root == f"{MEDALLION_URL}/trustgroup1"  # default de la discovery baked

    res = client.push_bundle(bundle)
    assert res.collection_id == MEDALLION_COLLECTION
    assert res.objects_sent == len(bundle["objects"])
    assert res.failure_count == 0
    assert res.status in ("complete", "pending")

    read = {o["id"]: o for o in client.get_objects(root, MEDALLION_COLLECTION)}
    assert sent_ids <= set(read)  # tout est relu
    for sent in bundle["objects"]:
        assert read[sent["id"]] == sent  # stocké tel quel

    # re-push identique : même clé d'idempotence, aucun doublon côté serveur
    res2 = client.push_bundle(bundle)
    assert res2.idempotency_key == res.idempotency_key
    read2 = [o for o in client.get_objects(root, MEDALLION_COLLECTION) if o["id"] in sent_ids]
    assert len(read2) == len(sent_ids)

    # version modified du même objet : remplacée, pas dupliquée
    modified = json.loads(json.dumps(bundle))
    for o in modified["objects"]:
        if o["type"] == "indicator":
            o["modified"] = "2026-06-01T00:00:00.000Z"
            o["name"] += "-v2"
    res3 = client.push_bundle(modified)
    # medallion compte l'objet inchangé (même id+modified) comme un échec du
    # re-push : la déduplication est côté serveur, ce qui compte est la relecture.
    assert res3.success_count >= 1  # la version modified de l'indicateur est acceptée
    read3 = {o["id"]: o for o in client.get_objects(root, MEDALLION_COLLECTION) if o["id"] in sent_ids}
    assert len(read3) == len(sent_ids)
    ind = next(o for o in read3.values() if o["type"] == "indicator")
    assert ind["modified"] == "2026-06-01T00:00:00.000Z" and ind["name"].endswith("-v2")


# ── Intégration : endpoint TAXII 2.1 d'OpenCTI (même compose) ─────────────────


def _opencti_token() -> str | None:
    for var in ("CTIPARSOR_TEST_OPENCTI_TOKEN", "OPENCTI_ADMIN_TOKEN"):
        val = (os.getenv(var) or "").strip()
        if val:
            return val
    if _docker_ok():
        r = _run(
            ["docker", "inspect", OPENCTI_CONTAINER, "--format", "{{range .Config.Env}}{{println .}}{{end}}"],
            timeout=30,
        )
        for line in r.stdout.splitlines():
            if line.startswith("APP__ADMIN__TOKEN="):
                return line.split("=", 1)[1].strip()
    return None


def _graphql(token: str, query: str, timeout: float = 30.0) -> dict:
    req = urllib.request.Request(
        OPENCTI_URL + "/graphql",
        data=json.dumps({"query": query}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.load(r)
    if data.get("errors"):
        raise RuntimeError(str(data["errors"])[:300])
    return data["data"]


@pytest.fixture()
def opencti():
    if not _docker_ok():
        pytest.skip("docker indisponible")
    token = _opencti_token()
    if token is None:
        pytest.skip("pas de token OpenCTI (CTIPARSOR_TEST_OPENCTI_TOKEN, OPENCTI_ADMIN_TOKEN ou le conteneur de test)")
    try:
        me = _graphql(token, "{ me { id } }")["me"]["id"]
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        pytest.skip(f"OpenCTI indisponible sur {OPENCTI_URL}: {exc}")
    yield {"token": token, "user_id": me}


def test_opencti_taxii_push_ingestion_collection(opencti, tmp_path):
    token = opencti["token"]
    uid = opencti["user_id"]
    name = f"ctiparsor-interop-1044-{uuid.uuid4()}"
    bundle = _bundle("opencti")
    ind_name = next(o["name"] for o in bundle["objects"] if o["type"] == "indicator")
    col: str | None = None
    try:
        add = _graphql(token, (
            'mutation { ingestionTaxiiCollectionAdd(input: {'
            f'name: "{name}", user_id: "{uid}", '
            f'authorized_members: [{{id: "{uid}", access_right: "admin"}}]'
            '}) { id } }'
        ))
        col = add["ingestionTaxiiCollectionAdd"]["id"]
        patched = _graphql(token, (
            'mutation { ingestionTaxiiCollectionFieldPatch(id: "' + col + '", '
            'input: {key: "ingestion_running", value: ["true"]}) { id ingestion_running } }'
        ))
        assert patched["ingestionTaxiiCollectionFieldPatch"]["ingestion_running"] is True

        client = _client(OPENCTI_URL, col, tmp_path, auth=token, auth_type="bearer")
        root = client.discover()
        assert root.startswith(f"{OPENCTI_URL}/taxii2/")

        res = client.push_bundle(bundle)
        assert res.objects_sent == len(bundle["objects"])
        assert res.failure_count == 0
        assert res.status in ("complete", "pending")

        deadline = time.time() + 240
        st = None
        while time.time() < deadline:
            st = client.get_status(root, res.status_ids[0])
            if st.status == "complete":
                break
            time.sleep(5)
        assert st is not None and st.status == "complete", f"statut final: {st}"
        assert st.failure_count == 0
        assert st.success_count == len(bundle["objects"])

        found = _graphql(token, f'{{ indicators(search: "{ind_name}") {{ edges {{ node {{ name }} }} }} }}')
        assert ind_name in [e["node"]["name"] for e in found["indicators"]["edges"]]
    finally:
        if col is not None:
            try:
                _graphql(token, f'mutation {{ ingestionTaxiiCollectionDelete(id: "{col}") {{ id }} }}')
            except (OSError, ValueError, RuntimeError):
                pass
