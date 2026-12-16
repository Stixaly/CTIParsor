"""#1092 — the direct OpenCTI export: what each object costs, and what the
destination's answer means.

Three bugs of api/opencti_client.py, each with its test first failing:

1. a mutation answered `{"data": {"<mutation>": null}}` (HTTP 200) was rangée
   dans `imported`: a refusal of the platform counted as an import.  It must be
   a refusal, with its reason, counted apart from the imports.
2. indicator and grouping went through the generic `stixDomainObjectAdd`,
   which loses fields (Indicator loses `valid_from`; Grouping needs `context`
   the generic input does not carry).  Each type must use its own mutation
   (`indicatorAdd`, `groupingAdd`), the way #978 did for `reportAdd`.
3. threat-actor was refused by the platform ("Type Threat-Actor has not
   available resolution") and artifact too ("Missing required elements for
   Artifact creation (hashes - url)"): threat-actor needs
   `threatActorGroupAdd` / `threatActorIndividualAdd` per its class, and an
   artifact must carry `hashes` or `url`.

The tests run against a loopback HTTP server of this process (the dev allowlist
lets 127.0.0.1 speak plain http), like tests/test_opencti_export.py.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import NAMESPACE_URL, uuid5

import pytest

from api.opencti_client import OpenCTIClient


def _sid(kind: str, name: str) -> str:
    return f"{kind}--{uuid5(NAMESPACE_URL, 'issue-1092/' + name)}"


def _bundle(objects: list[dict]) -> bytes:
    return json.dumps({"type": "bundle", "id": _sid("bundle", "b"), "objects": objects}).encode()


# ── A loopback GraphQL server that answers per mutation ───────────────────

class _Server:
    def __init__(self, handler):
        self.hits: list[dict] = []
        self.handler = handler          # (request dict) -> (status, payload dict)
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                request = json.loads(raw)
                owner.hits.append(request)
                status, payload = owner.handler(request)
                out = json.dumps(payload).encode()
                self.send_response(status)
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


@pytest.fixture()
def make_server():
    servers: list[_Server] = []

    def make(handler) -> _Server:
        server = _Server(handler)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


@pytest.fixture()
def dev_allowlist(monkeypatch):
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("OPENCTI_TIMEOUT_S", "5")


def _root_field(query: str) -> str | None:
    m = re.search(r"\{\s*(\w+)\s*\(", query)
    return m.group(1) if m else None


def _ok(mutations: dict | None = None):
    """A handler answering `{"data": {<mutation>: <value>}}`; value "ERROR"
    answers a GraphQL errors array; the default is {"id": "ok-1"}."""
    def handler(request: dict):
        field = _root_field(request["query"])
        value = (mutations or {}).get(field, {"id": "ok-1"})
        if value == "ERROR":
            return 200, {"errors": [{"message": "the platform refuses this object"}]}
        return 200, {"data": {field: value}}
    return handler


# ── 1. A null mutation result is a refusal, not an import ─────────────────────

def test_a_null_mutation_result_is_refused_not_imported(dev_allowlist, make_server):
    server = make_server(_ok({"identityAdd": None}))
    client = OpenCTIClient(server.url, token="test-token")
    identity = {"type": "identity", "id": _sid("identity", "null-case"), "name": "Null Co",
                "identity_class": "organization"}

    result = client.push_bundle(_bundle([identity]))

    assert result["imported"] == []
    assert len(result["refused"]) == 1
    assert result["refused"][0]["id"] == identity["id"]
    assert result["refused"][0]["type"] == "identity"
    assert "null" in result["refused"][0]["error"]
    [hit] = server.hits
    assert "identityAdd(" in hit["query"]


def test_a_mutation_result_without_id_is_refused_not_imported(dev_allowlist, make_server):
    server = make_server(_ok({"identityAdd": {}}))
    client = OpenCTIClient(server.url, token="test-token")
    identity = {"type": "identity", "id": _sid("identity", "no-id"), "name": "NoId Co",
                "identity_class": "organization"}

    result = client.push_bundle(_bundle([identity]))

    assert result["imported"] == []
    assert len(result["refused"]) == 1 and result["refused"][0]["id"] == identity["id"]
    assert "id" in result["refused"][0]["error"]


def test_one_null_and_one_ok_in_the_same_push(dev_allowlist, make_server):
    def handler(request: dict):
        field = _root_field(request["query"])
        if field == "identityAdd":
            return 200, {"data": {field: None}}
        return 200, {"data": {field: {"id": "ok-1"}}}

    server = make_server(handler)
    client = OpenCTIClient(server.url, token="test-token")
    identity = {"type": "identity", "id": _sid("identity", "mixed"), "name": "Mixed Co",
                "identity_class": "organization"}
    label = {"type": "label", "id": _sid("label", "mixed"), "value": "mixed-label"}

    result = client.push_bundle(_bundle([identity, label]))

    assert result["imported"] == [label["id"]]
    assert [r["id"] for r in result["refused"]] == [identity["id"]]


def test_a_graphql_error_is_still_a_refusal_with_its_message(dev_allowlist, make_server):
    server = make_server(_ok({"identityAdd": "ERROR"}))
    client = OpenCTIClient(server.url, token="test-token")
    identity = {"type": "identity", "id": _sid("identity", "err"), "name": "Err Co",
                "identity_class": "organization"}

    result = client.push_bundle(_bundle([identity]))

    assert result["imported"] == []
    assert result["refused"][0]["error"] == "the platform refuses this object"


# ── 2. Indicator and Grouping use their own mutations ───────────────────────

def test_indicator_uses_indicatorAdd_and_keeps_valid_from(dev_allowlist, make_server):
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    indicator = {
        "type": "indicator", "id": _sid("indicator", "i1"), "name": "evil ip",
        "pattern": "[ipv4-addr:value = '185.220.101.45']", "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00.000Z", "valid_until": "2026-06-01T00:00:00.000Z",
        "indicator_types": ["malicious-activity"],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}],
    }

    result = client.push_bundle(_bundle([indicator]))

    assert result["imported"] == [indicator["id"]] and result["refused"] == []
    [hit] = server.hits
    query = hit["query"]
    assert "indicatorAdd(" in query and "IndicatorAddInput!" in query
    assert "stixDomainObjectAdd" not in query
    inp = hit["variables"]["input"]
    assert inp["stix_id"] == indicator["id"] and inp["update"] is True
    assert inp["name"] == "evil ip"
    assert inp["pattern"] == indicator["pattern"]
    assert inp["pattern_type"] == "stix"
    assert inp["valid_from"] == indicator["valid_from"]
    assert inp["valid_until"] == indicator["valid_until"]
    assert inp["indicator_types"] == ["malicious-activity"]
    assert inp["killChainPhases"] == ["command-and-control"]


def test_grouping_uses_groupingAdd_with_its_context(dev_allowlist, make_server):
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    target = _sid("identity", "target")
    grouping = {
        "type": "grouping", "id": _sid("grouping", "g1"), "name": "APT29 cluster",
        "context": "threat-actor-attribution", "description": "clustered activity",
        "object_refs": [target],
    }

    result = client.push_bundle(_bundle([grouping]))

    assert result["imported"] == [grouping["id"]] and result["refused"] == []
    [hit] = server.hits
    query = hit["query"]
    assert "groupingAdd(" in query and "GroupingAddInput!" in query
    inp = hit["variables"]["input"]
    assert inp["stix_id"] == grouping["id"]
    assert inp["name"] == "APT29 cluster"
    assert inp["context"] == "threat-actor-attribution"
    assert inp["objects"] == [target]


def test_a_grouping_without_context_is_refused_without_any_call(dev_allowlist, make_server):
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    grouping = {"type": "grouping", "id": _sid("grouping", "no-context"), "name": "no context"}

    result = client.push_bundle(_bundle([grouping]))

    assert result["imported"] == []
    assert [r["id"] for r in result["refused"]] == [grouping["id"]]
    assert server.hits == []          # refused locally, never sent


# ── 3. Threat-actor per class, artifact with hashes or url ───────────────────

def test_threat_actor_group_and_individual_use_their_own_mutations(dev_allowlist, make_server):
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    group = {"type": "threat-actor", "id": _sid("threat-actor", "grp"), "name": "APT Group",
             "threat_actor_type": ["group"], "aliases": ["Group Alias"], "description": "a group"}
    individual = {"type": "threat-actor", "id": _sid("threat-actor", "ind"), "name": "John Doe",
                  "threat_actor_type": ["individual"]}

    result = client.push_bundle(_bundle([group, individual]))

    assert sorted(result["imported"]) == sorted([group["id"], individual["id"]])
    assert result["refused"] == []
    queries = [hit["query"] for hit in server.hits]
    assert any("threatActorGroupAdd(" in q and "ThreatActorGroupAddInput!" in q for q in queries)
    assert any("threatActorIndividualAdd(" in q and "ThreatActorIndividualAddInput!" in q for q in queries)
    by_name = {hit["variables"]["input"]["name"]: hit for hit in server.hits}
    group_inp = by_name["APT Group"]["variables"]["input"]
    assert group_inp["stix_id"] == group["id"] and group_inp["update"] is True
    assert group_inp["threat_actor_types"] == ["group"]
    assert group_inp["aliases"] == ["Group Alias"]
    assert group_inp["description"] == "a group"
    ind_inp = by_name["John Doe"]["variables"]["input"]
    assert ind_inp["threat_actor_types"] == ["individual"]


def test_artifact_carries_its_hashes_or_url(dev_allowlist, make_server):
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    artifact = {
        "type": "artifact", "id": _sid("artifact", "a1"),
        "url": "https://evil.example/payload", "mime_type": "application/x-dosexec",
        "hashes": {"SHA-256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    }

    result = client.push_bundle(_bundle([artifact]))

    assert result["imported"] == [artifact["id"]] and result["refused"] == []
    [hit] = server.hits
    query = hit["query"]
    assert "stixCyberObservableAdd(" in query and "$Artifact: ArtifactAddInput" in query
    variables = hit["variables"]
    assert variables["type"] == "Artifact" and variables["stix_id"] == artifact["id"]
    sub = variables["Artifact"]
    assert sub["url"] == artifact["url"]
    assert sub["hashes"] == [{"algorithm": "SHA-256", "hash": artifact["hashes"]["SHA-256"]}]
    assert sub["mime_type"] == "application/x-dosexec"


def test_an_artifact_with_neither_hashes_nor_url_is_refused_without_any_call(dev_allowlist, make_server):
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    artifact = {"type": "artifact", "id": _sid("artifact", "bare"), "payload_bin": "AAAA"}

    result = client.push_bundle(_bundle([artifact]))

    assert result["imported"] == []
    assert [r["id"] for r in result["refused"]] == [artifact["id"]]
    assert server.hits == []          # OpenCTI would refuse it: never sent


# ── A list field given as a bare string is one element, not characters ─────

def test_a_string_valued_list_field_is_sent_as_one_element_not_chars(dev_allowlist, make_server):
    # `indicator_types`, `aliases` and `object_refs` are STIX lists; a malformed
    # bundle may carry a bare string.  Iterating it would send one CHARACTER per
    # element (a vocabulary refusal at best); the string is the single element.
    server = make_server(_ok())
    client = OpenCTIClient(server.url, token="test-token")
    indicator = {"type": "indicator", "id": _sid("indicator", "strlist"), "name": "str list",
                 "pattern": "[ipv4-addr:value = '198.51.100.7']", "indicator_types": "malicious-activity"}
    actor = {"type": "threat-actor", "id": _sid("threat-actor", "stralias"), "name": "Str Alias",
             "threat_actor_type": "group", "aliases": "APT99"}
    target = _sid("identity", "one")
    grouping = {"type": "grouping", "id": _sid("grouping", "strref"), "name": "str ref",
                "context": "unspecified", "object_refs": target}

    result = client.push_bundle(_bundle([indicator, actor, grouping]))

    assert len(result["imported"]) == 3 and result["refused"] == [], result
    by_field = {_root_field(hit["query"]): hit["variables"]["input"] for hit in server.hits}
    assert by_field["indicatorAdd"]["indicator_types"] == ["malicious-activity"]
    assert by_field["threatActorGroupAdd"]["aliases"] == ["APT99"]
    assert by_field["groupingAdd"]["objects"] == [target]
