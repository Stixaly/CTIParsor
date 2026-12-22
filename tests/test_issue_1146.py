# tests/test_issue_1146.py
"""The OpenCTI draft export (#1146, ADR-0143): an export can target a draft
workspace of the destination instead of its knowledge base.

Unit and route tests run against a loopback GraphQL server that emulates an
OpenCTI platform, with or without draft workspaces (`FakeOpenCTI`).  The
nominal case runs against the REAL throwaway OpenCTI of docker/opencti-test
on 127.0.0.1:4000 (same skip mechanism as tests/test_opencti_export.py): a
draft push must leave the base untouched, the objects must be readable with the
`opencti-draft-id` header, and a second push must not create a second draft nor
a duplicate object.

Verified on the docker stack (platform 7.261215.0) by hand: a mutation sent
with `opencti-draft-id` lands in the draft and is invisible in the base
(`stixCoreObjects` search without the header: 0, with the header: 1), and
re-sending the same stix_id keeps a single object.  Draft workspaces appeared in
OpenCTI 6.6.0 (release notes), so 6.6.0 is the minimum version.
"""
# ruff: noqa: F811 - dev_allowlist, token_file and requires_opencti are fixtures of
# tests/test_opencti_export.py, imported here and used as test arguments.
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from api.opencti_client import DraftUnsupportedError, OpenCTIClient, ResponseError
from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    BUNDLE_FIXTURE,
    BUNDLE_JSON,
    OPENCTI_ADMIN_TOKEN,
    _add_destination,
    _add_job,
    _stix_core_object_count,
    _wait_for,
    dev_allowlist,
    requires_opencti,
    token_file,
)

DRAFT_NAME = "ctiparsor-export-0123456789abcdef"


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


# ── A loopback GraphQL server emulating an OpenCTI, with or without drafts ──────

class FakeOpenCTI:
    """Records every request (headers + parsed body) and answers the few GraphQL
    operations the draft flow uses: `about`, `draftWorkspaces`, `draftWorkspaceAdd`,
    and a generic accept for any object mutation."""

    def __init__(self, *, version: str = "7.261215.0", drafts: bool = True):
        self.version = version
        self.drafts_supported = drafts
        self.drafts: dict[str, str] = {}          # name -> id
        self.hits: list[dict] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                owner.hits.append({"path": self.path,
                                   "headers": {k.lower(): v for k, v in self.headers.items()},
                                   "body": raw})
                status, out = owner._dispatch(json.loads(raw) if raw else {})
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._httpd.server_address[1]}"

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    @staticmethod
    def _json(payload: dict) -> tuple[int, bytes]:
        return 200, json.dumps(payload).encode()

    def _dispatch(self, req: dict) -> tuple[int, bytes]:
        query = req.get("query") or ""
        variables = req.get("variables") or {}
        if "about" in query:
            return self._json({"data": {"about": {"version": self.version}}})
        if "draftWorkspaces" in query:
            if not self.drafts_supported:
                return self._json({"errors": [{"message": 'Cannot query field "draftWorkspaces" on type "Query".'}]})
            name = None
            for f in (variables.get("filters") or {}).get("filters") or []:
                if f.get("key") == ["name"]:
                    name = (f.get("values") or [None])[0]
            edges = [{"node": {"id": did, "name": n}} for n, did in self.drafts.items()
                     if name is None or n == name]
            return self._json({"data": {"draftWorkspaces": {"edges": edges,
                                                            "pageInfo": {"globalCount": len(edges)}}}})
        if "draftWorkspaceAdd" in query:
            if not self.drafts_supported:
                return self._json({"errors": [{"message": 'Cannot query field "draftWorkspaceAdd" '
                                                            'on type "Mutation".'}]})
            name = (variables.get("input") or {}).get("name") or ""
            if name not in self.drafts:
                self.drafts[name] = f"draft-{len(self.drafts) + 1:04d}-4000-8000-000000000000"
            return self._json({"data": {"draftWorkspaceAdd": {"id": self.drafts[name], "name": name}}})
        # any object mutation: accepted; the single data field is what push_bundle reads
        return self._json({"data": {"mutation": {"id": "ok-1"}}})

    def queries(self) -> list[str]:
        return [json.loads(h["body"]).get("query") or "" for h in self.hits]

    def object_mutations(self) -> list[dict]:
        """The hits of object mutations (not the draft management calls)."""
        return [h for h, q in zip(self.hits, self.queries(), strict=True)
                if q.startswith("mutation") and "draftWorkspace" not in q]


@pytest.fixture()
def fake_opencti():
    servers: list[FakeOpenCTI] = []

    def make(**kwargs) -> FakeOpenCTI:
        server = FakeOpenCTI(**kwargs)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


def _job_and_dest(temp_db, server, job_id: str = "j1", name: str = "opencti"):
    _add_job(temp_db, job_id, status="completed", bundle_json=BUNDLE_JSON,
             bundle_validation="validated", tlp_level="AMBER")
    _add_destination(temp_db, name, server.url, "RED")


# ── The client: draft resolution ───────────────────────────────────────────

def test_ensure_draft_creates_then_reuses(dev_allowlist, fake_opencti):
    server = fake_opencti()
    client = OpenCTIClient(server.url, token="test-token")
    first = client.ensure_draft(DRAFT_NAME)
    assert first["created"] is True and first["name"] == DRAFT_NAME and first["id"]
    second = client.ensure_draft(DRAFT_NAME)
    assert second == {**first, "created": False}
    adds = [q for q in server.queries() if "draftWorkspaceAdd" in q]
    assert len(adds) == 1                       # the second call reused: no second draft
    assert len(server.drafts) == 1


def test_ensure_draft_refused_on_old_version(dev_allowlist, fake_opencti):
    server = fake_opencti(version="6.5.3")
    client = OpenCTIClient(server.url, token="test-token")
    with pytest.raises(DraftUnsupportedError) as exc:
        client.ensure_draft(DRAFT_NAME)
    assert "6.6.0" in str(exc.value)
    # only the version probe went out: no draft lookup, no mutation, nothing pushed
    assert server.queries() and all("about" in q for q in server.queries())
    assert not server.drafts


def test_ensure_draft_refused_when_fields_missing(dev_allowlist, fake_opencti):
    server = fake_opencti(version="7.99.0", drafts=False)
    client = OpenCTIClient(server.url, token="test-token")
    with pytest.raises(DraftUnsupportedError):
        client.ensure_draft(DRAFT_NAME)
    assert not server.drafts


def test_draft_url_points_at_the_platform_page(dev_allowlist, fake_opencti):
    server = fake_opencti()
    client = OpenCTIClient(server.url, token="test-token")
    assert client.draft_url("draft-0001-4000-8000-000000000000") == \
        f"{server.url}/dashboard/drafts/draft-0001-4000-8000-000000000000"


# ── The client: the push itself ──────────────────────────────────────────────

def test_push_bundle_in_draft_sends_the_header_on_every_mutation(dev_allowlist, fake_opencti):
    server = fake_opencti()
    client = OpenCTIClient(server.url, token="test-token")
    draft = client.ensure_draft(DRAFT_NAME)
    result = client.push_bundle(BUNDLE_JSON.encode(), draft_id=draft["id"])
    assert result["refused"] == [] and len(result["imported"]) == 3
    mutations = server.object_mutations()
    assert len(mutations) == 3
    assert all(h["headers"].get("opencti-draft-id") == draft["id"] for h in mutations)
    # the draft management calls themselves carry no draft header
    mgmt = [h for h in server.hits if h not in mutations]
    assert mgmt and all("opencti-draft-id" not in h["headers"] for h in mgmt)


def test_push_bundle_direct_sends_no_draft_header(dev_allowlist, fake_opencti):
    server = fake_opencti()
    client = OpenCTIClient(server.url, token="test-token")
    result = client.push_bundle(BUNDLE_JSON.encode())
    assert result["refused"] == []
    assert server.object_mutations()
    assert all("opencti-draft-id" not in h["headers"] for h in server.hits)
    assert all("draftWorkspace" not in q for q in server.queries())


def test_push_bundle_rejects_a_malformed_draft_id(dev_allowlist, fake_opencti):
    server = fake_opencti()
    client = OpenCTIClient(server.url, token="test-token")
    with pytest.raises(ResponseError):
        client.push_bundle(BUNDLE_JSON.encode(), draft_id="bad\r\nX-Injected: 1")
    assert server.hits == []                    # refused before any network call


# ── The route ────────────────────────────────────────────────────────────────

def test_route_draft_export_delivered_and_ledger_keeps_the_draft(temp_db, temp_db_client, token_file,
                                                                dev_allowlist, fake_opencti):
    server = fake_opencti()
    _job_and_dest(temp_db, server)
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti", "mode": "draft"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "delivered" and body["attempts"] == 1
    draft = body["result"]["draft"]
    key = hashlib.sha256(BUNDLE_JSON.encode()).hexdigest()
    assert draft["name"] == f"ctiparsor-export-{key[:16]}"
    assert draft["created"] is True and re.fullmatch(r"[A-Za-z0-9-]{1,64}", draft["id"])
    assert draft["url"] == f"{server.url}/dashboard/drafts/{draft['id']}"
    # every object mutation carried the draft header
    mutations = server.object_mutations()
    assert mutations and all(h["headers"].get("opencti-draft-id") == draft["id"] for h in mutations)
    # the ledger keeps the draft id, name and link
    rows = temp_db_client.get("/api/jobs/j1/export").json()
    assert len(rows) == 1 and rows[0]["status"] == "delivered"
    assert rows[0]["result"]["draft"]["id"] == draft["id"]
    assert rows[0]["result"]["draft"]["url"] == draft["url"]
    # second export of the same bundle in draft mode: answered from the ledger,
    # nothing re-sent, no second draft
    hits = len(server.hits)
    r2 = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti", "mode": "draft"})
    assert r2.status_code == 200 and r2.json()["status"] == "delivered" and r2.json()["attempts"] == 1
    assert len(server.hits) == hits
    assert len(server.drafts) == 1


def test_route_draft_export_reuses_the_draft_across_destination_rows(temp_db, temp_db_client, token_file,
                                                                      dev_allowlist, fake_opencti):
    # two destination rows pointing at the SAME platform: the draft export of the
    # same bundle through the second row reuses the draft by name — no duplicate
    server = fake_opencti()
    _add_job(temp_db, "j1", status="completed", bundle_json=BUNDLE_JSON,
             bundle_validation="validated", tlp_level="AMBER")
    _add_destination(temp_db, "opencti-a", server.url, "RED")
    _add_destination(temp_db, "opencti-b", server.url, "RED")
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti-a", "mode": "draft"})
    assert r.status_code == 200, r.text
    r2 = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti-b", "mode": "draft"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["result"]["draft"]["id"] == r.json()["result"]["draft"]["id"]
    assert r2.json()["result"]["draft"]["created"] is False
    assert len(server.drafts) == 1
    adds = [q for q in server.queries() if "draftWorkspaceAdd" in q]
    assert len(adds) == 1


def test_route_draft_unsupported_is_an_explicit_refusal_never_a_base_push(temp_db, temp_db_client, token_file,
                                                                         dev_allowlist, fake_opencti):
    server = fake_opencti(version="6.5.0")
    _job_and_dest(temp_db, server)
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti", "mode": "draft"})
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["error"] == "draft_not_supported" and detail["destination"] == "opencti"
    assert "6.6.0" in detail["detail"]
    # nothing was pushed: only the version probe went out — no draft lookup, no
    # object mutation, and the header never appeared (no silent base push)
    assert server.queries() and all("about" in q for q in server.queries())
    assert all("opencti-draft-id" not in h["headers"] for h in server.hits)
    # the refusal is explicit in the answer and leaves no ledger row
    assert temp_db_client.get("/api/jobs/j1/export").json() == []


def test_route_default_mode_is_direct_and_never_touches_drafts(temp_db, temp_db_client, token_file,
                                                               dev_allowlist, fake_opencti):
    server = fake_opencti()
    _job_and_dest(temp_db, server)
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 200, r.text
    assert "draft" not in (r.json()["result"] or {})
    assert all("draftWorkspace" not in q for q in server.queries())
    assert all("opencti-draft-id" not in h["headers"] for h in server.hits)


def test_route_mode_is_never_silently_switched(temp_db, temp_db_client, token_file, dev_allowlist, fake_opencti):
    # a bundle already delivered in direct mode is refused for a draft request —
    # no draft is even created on the destination
    server = fake_opencti()
    _job_and_dest(temp_db, server)
    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti", "mode": "direct"})
    assert r.status_code == 200, r.text
    r2 = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti", "mode": "draft"})
    assert r2.status_code == 409 and "direct" in r2.json()["detail"]
    assert not server.drafts
    # and the reverse
    _add_job(temp_db, "j2", status="completed", bundle_json=BUNDLE_JSON,
             bundle_validation="validated", tlp_level="AMBER")
    _add_destination(temp_db, "other", server.url, "RED")
    r3 = temp_db_client.post("/api/jobs/j2/export/opencti", json={"destination": "other", "mode": "draft"})
    assert r3.status_code == 200, r3.text
    r4 = temp_db_client.post("/api/jobs/j2/export/opencti", json={"destination": "other", "mode": "direct"})
    assert r4.status_code == 409 and "draft" in r4.json()["detail"]


# ── Nominal case: the REAL docker/opencti-test instance ──────────────────────

def _graphql_hdr(query: str, variables: dict | None = None, draft_id: str | None = None) -> dict:
    import httpx
    headers = {"Authorization": f"Bearer {OPENCTI_ADMIN_TOKEN}"}
    if draft_id:
        headers["opencti-draft-id"] = draft_id
    r = httpx.post("http://127.0.0.1:4000/graphql", timeout=30,
                   json={"query": query, "variables": variables or {}}, headers=headers)
    r.raise_for_status()
    return r.json()


def _draft_count(name: str) -> int:
    data = _graphql_hdr(
        "query($f: FilterGroup!) { draftWorkspaces(first: 100, filters: $f) { pageInfo { globalCount } } }",
        {"f": {"mode": "and", "filterGroups": [],
               "filters": [{"key": ["name"], "operator": "eq", "mode": "or", "values": [name]}]}})
    return data["data"]["draftWorkspaces"]["pageInfo"]["globalCount"]


def _draft_object_count(draft_id: str) -> int:
    data = _graphql_hdr("query { stixCoreObjects(first: 1) { pageInfo { globalCount } } }", draft_id=draft_id)
    return data["data"]["stixCoreObjects"]["pageInfo"]["globalCount"]


def _base_exact_count(name: str) -> int:
    """Base objects whose name is EXACTLY `name` (eq filter).  The full-text
    `search` tokenizes and would match same-prefix reports of earlier runs on a
    throwaway instance that persists between runs."""
    data = _graphql_hdr(
        "query($f: FilterGroup!) { stixCoreObjects(first: 10, filters: $f) { pageInfo { globalCount } } }",
        {"f": {"mode": "and", "filterGroups": [],
               "filters": [{"key": ["name"], "operator": "eq", "mode": "or", "values": [name]}]}})
    return data["data"]["stixCoreObjects"]["pageInfo"]["globalCount"]


@requires_opencti
def test_draft_export_on_real_opencti_base_untouched_no_doublon(temp_db, temp_db_client, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("OPENCTI_RETRY_BACKOFF_S", "0")
    monkeypatch.setenv("OPENCTI_TIMEOUT_S", "30")
    tok = tmp_path / "opencti_token"
    tok.write_text(OPENCTI_ADMIN_TOKEN + "\n")
    os.chmod(tok, 0o600)
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(tok))

    # a fresh copy of the fixture with unique ids/names per run
    bundle = json.loads(BUNDLE_FIXTURE.read_text(encoding="utf-8"))
    ren = {}
    for obj in bundle["objects"]:
        if obj["type"] != "marking-definition":
            ren[obj["id"]] = f"{obj['type']}--{uuid.uuid4()}"
    for obj in bundle["objects"]:
        obj["id"] = ren.get(obj["id"], obj["id"])
        for ref in ("source_ref", "target_ref"):
            if ref in obj:
                obj[ref] = ren.get(obj[ref], obj[ref])
        if obj["type"] == "report":
            obj["name"] = f"{obj['name']} [{uuid.uuid4().hex[:8]}]"
    report_name = next(o["name"] for o in bundle["objects"] if o["type"] == "report")
    bundle_json = json.dumps(bundle)
    _add_job(temp_db, "j-draft", status="completed", bundle_json=bundle_json,
             bundle_validation="validated", tlp_level="AMBER")

    r = temp_db_client.post("/api/export/destinations",
                            json={"name": "opencti-draft", "url": "http://127.0.0.1:4000", "max_tlp": "RED"})
    assert r.status_code == 200, r.text
    base_before = _stix_core_object_count()

    # the draft export is delivered, and the row carries the draft
    r = temp_db_client.post("/api/jobs/j-draft/export/opencti",
                            json={"destination": "opencti-draft", "mode": "draft"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "delivered", body
    assert body["result"]["refused"] == [], body["result"]
    draft = body["result"]["draft"]
    key = hashlib.sha256(bundle_json.encode("utf-8")).hexdigest()
    assert draft["name"] == f"ctiparsor-export-{key[:16]}"
    assert draft["created"] is True
    assert draft["url"] == f"http://127.0.0.1:4000/dashboard/drafts/{draft['id']}"
    assert _draft_count(draft["name"]) == 1

    # the objects are in the DRAFT (readable with the header) ...
    assert _wait_for(lambda: _draft_object_count(draft["id"]) >= 8, timeout=180), \
        "the pushed objects are not readable in the draft"
    # ... and NOT in the base: exact-name eq filter, and the base count is stable
    # (indexing is asynchronous: give it time, then check)
    assert _wait_for(lambda: _base_exact_count(report_name) == 0, timeout=60)
    assert _wait_for(lambda: _stix_core_object_count() == base_before, timeout=120)

    # second push of the same bundle, same destination: ledger short-circuit, one draft
    r2 = temp_db_client.post("/api/jobs/j-draft/export/opencti",
                             json={"destination": "opencti-draft", "mode": "draft"})
    assert r2.status_code == 200 and r2.json()["status"] == "delivered" and r2.json()["attempts"] == 1
    assert _draft_count(draft["name"]) == 1

    # same bundle through a SECOND destination row (same platform): the draft is
    # reused by name — no second draft, and the draft's object count stays stable
    r = temp_db_client.post("/api/export/destinations",
                            json={"name": "opencti-draft-2", "url": "http://127.0.0.1:4000", "max_tlp": "RED"})
    assert r.status_code == 200, r.text
    before = _draft_object_count(draft["id"])
    r3 = temp_db_client.post("/api/jobs/j-draft/export/opencti",
                             json={"destination": "opencti-draft-2", "mode": "draft"})
    assert r3.status_code == 200 and r3.json()["status"] == "delivered", r3.text
    assert r3.json()["result"]["draft"]["id"] == draft["id"]
    assert r3.json()["result"]["draft"]["created"] is False
    assert _draft_count(draft["name"]) == 1
    stable = _wait_for(lambda: _draft_object_count(draft["id"]) == before, timeout=120)
    assert stable, "a second draft push of the same bundle added objects (doublons)"
    assert _base_exact_count(report_name) == 0, "the draft push leaked into the base"
    assert _stix_core_object_count() == base_before, "the draft push leaked into the base"

    # the ledger keeps the draft id on both rows
    rows = temp_db_client.get("/api/jobs/j-draft/export").json()
    assert {row["destination"] for row in rows} == {"opencti-draft", "opencti-draft-2"}
    assert all(row["status"] == "delivered" and row["result"]["draft"]["id"] == draft["id"] for row in rows)
