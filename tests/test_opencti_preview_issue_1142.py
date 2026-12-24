"""Read-only OpenCTI preview (#1142), through the API and a loopback GraphQL server."""

import hashlib
import json
import time
from datetime import datetime
from threading import Event, Thread
from time import monotonic as _monotonic

import pytest

from api import opencti_client
from tests import test_opencti_export
from tests.test_opencti_export import _add_destination, _add_job, _graphql_ok, _sid

_reset_limiter = test_opencti_export._reset_limiter
dev_allowlist = test_opencti_export.dev_allowlist
make_server = test_opencti_export.make_server
token_file = test_opencti_export.token_file

PATH = "/api/jobs/j1/export/opencti/preview"
BODY = {"destination": "opencti"}
NOT_EXPORTED_AS_STORED = "the export does not yet send this type as OpenCTI stores it"


def _object(kind, name, **fields):
    return {"id": _sid(kind, name), "type": kind, "name": name, **fields}


def _node(kind, name, *, aliases=None, key=None):
    return {"id": key or _sid(kind, name).split("--")[1], "entity_type": kind,
            "name": name, "aliases": aliases}


def _page(*nodes, more=False, cursor=None, count=None):
    return {
        "data": {"stixDomainObjects": {
            "edges": [{"node": node} for node in nodes],
            "pageInfo": {"hasNextPage": more, "endCursor": cursor or ("last" if nodes else ""),
                         "globalCount": len(nodes) if count is None else count},
        }},
    }


def _answer(data):
    return _graphql_ok(json.dumps(data).encode())


@pytest.fixture(autouse=True)
def _setup(_reset_limiter, dev_allowlist, token_file):
    """Use the push fixtures for destination transport, token and limiter."""


@pytest.fixture
def register(temp_db, make_server):
    def create(answer, *objects, **overrides):
        server = make_server({"/graphql": answer})
        bundle = json.dumps({"type": "bundle", "objects": list(objects)})
        _add_destination(temp_db, url=server.url, max_tlp="AMBER")
        _add_job(temp_db, "j1", **{
            "bundle_json": bundle, "bundle_validation": "validated", "tlp_level": "AMBER", **overrides,
        })
        return server, bundle

    return create


def _preview(client):
    response = client.post(PATH, json=BODY)
    assert response.status_code == 200, response.text
    return response.json()


def test_preview_states_exact_aliases_and_read_only(temp_db, temp_db_client, register, caplog, token_file):
    nodes = [
        _node("Malware", "Alias owner", aliases=["Aliased", "OpenCTI-only alias"]),
        _node("Malware", "Duplicate"),
        _node("Malware", "Second owner", aliases=["Duplicate"]),
        _node("Tool", "Other type"),
        _node("Malware", "Known under bundle alias"),
    ]
    report = [
        _object("malware", "New"),
        _object("malware", "Aliased"),
        _object("malware", "Duplicate"),
        _object("malware", "Other type"),
        _object("malware", "Incoming", aliases=["Known under bundle alias"]),
        _object("identity", "Energy", identity_class="class"),
        _object("location", "France", country="FR"),
    ]
    server, bundle = register(_answer(_page(*nodes)), *report)
    result = _preview(temp_db_client)
    assert result["destination"] == "opencti"
    assert result["bundle_sha256"] == hashlib.sha256(bundle.encode()).hexdigest()
    assert datetime.fromisoformat(result["checked_at"]).tzinfo is not None
    assert result["counts"] == {"new": 1, "joins": 2, "ambiguous": 2, "unverified": 2}
    items = result["objects"]
    assert [(item["stix_id"], item["type"], item["name"]) for item in items] == [
        (obj["id"], obj["type"], obj["name"]) for obj in report
    ]
    assert [item["state"] for item in items] == [
        "new", "joins", "ambiguous", "ambiguous", "joins", "unverified", "unverified",
    ]
    assert items[1]["opencti_id"] == nodes[0]["id"]
    assert items[1]["opencti_name"] == "Alias owner"
    assert items[4]["opencti_id"] == nodes[4]["id"]
    assert "opencti_id" not in items[2]
    assert [item["reason"] for item in items[-2:]] == [NOT_EXPORTED_AS_STORED] * 2
    assert "OpenCTI-only alias" not in json.dumps(result)
    token = token_file.read_text().strip()
    assert token not in json.dumps(result) and token not in caplog.text
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT bundle_json FROM jobs WHERE id='j1'").fetchone()["bundle_json"] == bundle
        assert conn.execute("SELECT count(*) AS n FROM export_jobs").fetchone()["n"] == 0
    [hit] = server.hits
    assert hit["headers"]["authorization"] == f"Bearer {token}"
    request = json.loads(hit["body"])
    assert "stixDomainObjects(" in request["query"] and "search" not in request["query"]
    assert "mutation" not in request["query"] and token not in hit["body"].decode()
    filters = request["variables"]["filters"]
    assert filters["mode"] == "or" and filters["filterGroups"] == []
    assert {tuple(item["key"]) for item in filters["filters"]} == {("name",), ("aliases",)}
    for item in filters["filters"]:
        assert item["operator"] == "eq" and item["mode"] == "or"
        assert set(item["values"]) == {"New", "Aliased", "Duplicate", "Other type", "Incoming",
                                       "Known under bundle alias"}


@pytest.mark.parametrize("reply", [
    b"not-json-private-destination-data",
    b'{"a":' + b"[" * 40 + b'"private-destination-data"' + b"]" * 40 + b"}",
    json.dumps(_page(_node("Unexpected-Type", "Aliased"))).encode(),
    json.dumps(_page(_node("Malware", "private-destination-data" * 1024, aliases=["Aliased"]))).encode(),
    json.dumps(_page(_node("Malware", "Unrelated Aliased"))).encode(),
    json.dumps({**_page(), "errors": [{"message": "private-destination-data"}]}).encode(),
    json.dumps(_page(_node("Malware", "Aliased"), count=2)).encode(),
], ids=["invalid", "too-deep", "wrong-type", "oversized-field", "substring", "graphql-error", "truncated"])
def test_invalid_answers_are_unverified(temp_db_client, register, caplog, reply):
    server, _ = register(_graphql_ok(reply), _object("malware", "Aliased"))
    result = _preview(temp_db_client)
    [item] = result["objects"]
    assert item["state"] == "unverified" and item["reason"]
    assert "opencti_id" not in item and "opencti_name" not in item
    assert "private-destination-data" not in json.dumps(result)
    assert "private-destination-data" not in caplog.text
    assert len(server.hits) == 1


def test_redirect_does_not_send_names_elsewhere(temp_db_client, register, make_server):
    other = make_server({"/graphql": _answer(_page())})
    server, _ = register((307, {"Location": other.url + "/graphql"}, b""), _object("malware", "Private name"))
    assert _preview(temp_db_client)["objects"][0]["state"] == "unverified"
    assert len(server.hits) == 1 and b"Private name" in server.hits[0]["body"]
    assert other.hits == []


def test_unsearchable_exact_names_are_unverified_without_a_request(temp_db_client, register):
    server, _ = register(_answer(_page()), _object("malware", "EXISTS"), _object("malware", "📚" * 257))
    result = _preview(temp_db_client)
    assert [item["state"] for item in result["objects"]] == ["unverified", "unverified"]
    assert server.hits == []


@pytest.mark.parametrize("limit", ["complete", "boundary", "pages", "requests", "clock"])
def test_pagination_and_budgets(temp_db_client, register, monkeypatch, limit):
    now = [0.0]
    monkeypatch.setattr(opencti_client, "_monotonic", lambda: now[0], raising=False)
    monkeypatch.setattr(opencti_client, "PREVIEW_NAMES_PER_REQUEST", 1, raising=False)
    if limit == "boundary":
        monkeypatch.setattr(opencti_client, "PREVIEW_PAGE_SIZE", 1, raising=False)
    if limit == "requests":
        monkeypatch.setattr(opencti_client, "PREVIEW_MAX_REQUESTS", 2, raising=False)
    if limit == "pages":
        monkeypatch.setattr(opencti_client, "PREVIEW_MAX_PAGES", 1, raising=False)

    def reply(handler):
        variables = json.loads(server.hits[-1]["body"])["variables"]
        [name] = variables["filters"]["filters"][0]["values"]
        if name == "First":
            page = _page()
        elif variables["after"] is None:
            page = _page(_node("Campaign", "Second"), more=True, cursor="page-one",
                         count=1 if limit == "boundary" else 2)
            if limit == "clock":
                now[0] = 21.0
        else:
            assert variables["after"] == "page-one"
            page = (_page(count=1) if limit == "boundary" else
                    _page(_node("Campaign", "Another", aliases=["Second"]), count=2))
        status, _, content = _answer(page)
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(content)))
        handler.end_headers()
        handler.wfile.write(content)

    server, _ = register(reply, _object("campaign", "First"), _object("campaign", "Second"))
    expected = {"complete": "ambiguous", "boundary": "joins"}
    assert [item["state"] for item in _preview(temp_db_client)["objects"]] == ["new", expected.get(limit, "unverified")]
    assert len(server.hits) == (3 if limit in expected else 2)


@pytest.mark.parametrize(("overrides", "body", "path", "status"), [
    ({"tlp_level": "RED"}, BODY, PATH, 409),
    ({"tlp_level": "UNKNOWN"}, BODY, PATH, 409),
    ({"bundle_validation": "invalid"}, BODY, PATH, 409),
    ({"bundle_validation": "unverified"}, BODY, PATH, 409),
    ({"bundle_json": None}, BODY, PATH, 409),
    ({}, {"destination": "unknown"}, PATH, 400),
    ({}, {"destination": "https://example.test"}, PATH, 400),
    ({}, BODY, PATH.replace("/j1/", "/missing/"), 404),
], ids=["tlp", "unknown-tlp", "invalid", "unverified", "no-bundle", "unknown", "url", "missing-job"])
def test_preview_rejects_before_network(temp_db_client, register, overrides, body, path, status):
    server, _ = register(_answer(_page()), _object("tool", "Test"), **overrides)
    response = temp_db_client.post(path, json=body)
    assert response.status_code == status
    if status == 404:
        assert response.json()["detail"] == "Job not found"
    assert server.hits == []


def test_preview_token_unreadable(temp_db_client, register, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(tmp_path / "missing"))
    server, _ = register(_answer(_page()), _object("tool", "Test"))
    response = temp_db_client.post(PATH, json=BODY)
    assert response.status_code == 503
    assert "OPENCTI_TOKEN_FILE" in response.json()["detail"]
    assert server.hits == []


def test_preview_needs_analyst(auth_client, make_user, sign_in, register):
    server, _ = register(_answer(_page()), _object("tool", "Test"))
    reader = sign_in(make_user("reader", "rory"))
    assert auth_client.post(PATH, headers=reader, json=BODY).status_code == 403
    assert server.hits == []
    analyst = sign_in(make_user("analyst", "anu"))
    assert auth_client.post(PATH, headers=analyst, json=BODY).status_code == 200
    assert len(server.hits) == 1


# Defect 1 (repro from preuves/1142/test_repro_bugs_1142.py): OpenCTI eq is case/accent folded.
@pytest.mark.parametrize("both_exist", [False, True])
def test_eq_normalized_hits_cannot_disappear_in_a_batch(make_server, both_exist):
    # OpenCTI 7.261210.0 filters name.keyword using lowercase + ASCII folding.
    # The returned node's name, unlike the index term, has its original spelling.
    names = ["Café", "CAFE"]
    nodes = [_node("Malware", name) for name in (names if both_exist else names[:1])]
    server = make_server({"/graphql": _answer(_page(*nodes))})
    result = opencti_client.preview_names(server.url, "fake", names)
    [hit] = server.hits
    assert json.loads(hit["body"])["variables"]["filters"]["filters"][0]["values"] == names
    expected_count = len(nodes)
    # Returning an explicit indeterminate reason is also safe if equivalence
    # cannot be verified locally. Returning fewer candidates than eq found is not.
    for matches in result.values():
        assert isinstance(matches, str) or len(matches) == expected_count, result


# Measured on OpenCTI 7.261215.0: the read folds accents, the import does not (docs/eval/opencti-preview-1142.md).
@pytest.mark.parametrize("held, state, reason", [
    ([("Malware", "Café", None)], "new", True),
    ([("Tool", "Café", None)], "new", True),
    ([("Malware", "Other", ["Càfe"])], "new", True),
    ([("Malware", "ＣＡＦＥ", None)], "new", True),
    ([("Malware", "cafe", None)], "joins", False),
    ([("Malware", "Other", ["Cafe"])], "joins", False),
    # The object the import joins is not made ambiguous by its accented homonym.
    ([("Malware", "Café", None), ("Malware", "cafe", None)], "joins", False),
    ([("Tool", "cafe", None), ("Malware", "Café", None)], "ambiguous", False),
])
def test_accents_separate_what_an_import_joins(temp_db_client, register, held, state, reason):
    nodes = [_node(kind, name, aliases=aliases) for kind, name, aliases in held]
    register(_answer(_page(*nodes)), _object("malware", "CAFE"))
    [item] = _preview(temp_db_client)["objects"]
    assert item["state"] == state
    assert ("other accents" in item.get("reason", "")) is reason
    if state == "joins":
        assert item["opencti_id"] == next(n["id"] for n in nodes if "é" not in n["name"])
    else:
        assert "opencti_id" not in item


def test_a_decomposed_accent_is_another_name_for_an_import(temp_db_client, register):
    register(_answer(_page(_node("Malware", "Cafe\u0301"))), _object("malware", "Caf\u00e9"))
    [item] = _preview(temp_db_client)["objects"]
    assert item["state"] == "new" and "letter forms" in item["reason"]


@pytest.mark.parametrize("one, other, same", [
    ("Orchid", " ORCHID\u00a0", True), ("İstanbul", "i\u0307stanbul", True), ("ΟΔΟΣ", "οδος", True),
    ("Straße", "STRASSE", False), ("Café", "Cafe", False), ("Caf\u00e9", "Cafe\u0301", False),
])
def test_same_name_compares_as_the_import_does(one, other, same):
    assert (opencti_client.same_name(one) == opencti_client.same_name(other)) is same


# Defect 2 (repro): a short page announcing more, then an empty page, is contradictory.
def test_inconsistent_short_page_must_not_look_complete(temp_db_client, register):
    def reply(handler):
        variables = json.loads(server.hits[-1]["body"])["variables"]
        if variables["after"] is None:
            page = _page(_node("Malware", "Existing"), more=True, count=1)
        else:
            page = _page(count=1)
        body = json.dumps(page).encode()
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    server, _ = register(reply, _object("malware", "Existing"), _object("malware", "Absent"))
    result = _preview(temp_db_client)
    assert len(server.hits) == 2
    assert [item["state"] for item in result["objects"]] == ["unverified", "unverified"]


# Defect 3 (repro): a preview answer shorter than its Content-Length is not an empty answer.
def test_http_response_cut_short_must_not_look_empty(temp_db_client, register):
    def truncated(handler):
        body = json.dumps(_page()).encode()
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body) + 32))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(body)
        handler.close_connection = True

    server, _ = register(truncated, _object("malware", "Absent"))
    result = _preview(temp_db_client)
    assert len(server.hits) == 1
    assert result["objects"][0]["state"] == "unverified"


# Defect 4 (repro, adapted): a DNS lookup that never returns must not block other destinations.
def test_timed_out_dns_must_not_block_healthy_destinations(monkeypatch, make_server):
    slow = Event()
    release = Event()
    real_resolve = opencti_client._resolve_all
    server = make_server({"/graphql": _answer(_page())})
    attempts = []

    def resolve(host, port):
        if host == "delayed.invalid":
            attempts.append(host)
            slow.set()
            release.wait(5)
        return real_resolve("127.0.0.1", port)

    monkeypatch.setattr(opencti_client, "_resolve_all", resolve)
    monkeypatch.setattr(opencti_client, "PREVIEW_TIMEOUT_S", 0.25)
    try:
        for _ in range(opencti_client._PREVIEW_MAX_IO):
            assert isinstance(opencti_client.preview_names("https://delayed.invalid", "fake", ["Query"])["Query"], str)
        # At most one blocking operation per destination host: the slow host was resolved once.
        assert slow.is_set() and len(attempts) == 1
        result = opencti_client.preview_names(server.url, "fake", ["Healthy"])
        assert result["Healthy"] == [], result
    finally:
        release.set()


# Tour 2, B1 (probe): the key folds Latin diacritics only. Kana dakuten (U+3099) is not a
# Latin diacritic: 「が」 must not collapse onto 「か」 when OpenCTI returns only 「か」.
def test_kana_objects_are_not_ambiguous_when_both_exist(temp_db_client, register):
    server, _ = register(_answer(_page(_node("Malware", "か"), _node("Malware", "が"), count=2)),
                         _object("malware", "か"), _object("malware", "が"))
    states = [(i["name"], i["state"]) for i in _preview(temp_db_client)["objects"]]
    assert states == [("か", "joins"), ("が", "joins")], states


def test_kana_object_without_match_is_not_joined(temp_db_client, register):
    server, _ = register(_answer(_page(_node("Malware", "か"), count=1)),
                         _object("malware", "か"), _object("malware", "が"))
    states = [(i["name"], i["state"]) for i in _preview(temp_db_client)["objects"]]
    assert states == [("か", "joins"), ("が", "new")], states


# Tour 2, B2 (probe): the FIXED reason must be checked, not only the unverified state.
def test_unattributable_node_gives_its_fixed_reason(temp_db_client, register):
    server, _ = register(_answer(_page(_node("Malware", "Unrelated"))), _object("malware", "Aliased"))
    [item] = _preview(temp_db_client)["objects"]
    assert item["state"] == "unverified"
    assert item["reason"] == "OpenCTI matched a name the preview cannot attribute", item


# F2: the per-host exclusion only guards the (non-interruptible) DNS step.
# Two previews to the same slow destination must both get their result — the
# second caller is not rejected with "still has a lookup in progress".
def test_two_concurrent_previews_to_same_host_both_succeed(temp_db, temp_db_client, make_server):
    def slow_reply(handler):
        time.sleep(1.0)  # under the 20 s preview deadline
        body = json.dumps(_page(_node("Malware", "Alpha"))).encode()
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    server = make_server({"/graphql": slow_reply})
    bundle = json.dumps({"type": "bundle", "objects": [_object("malware", "Alpha")]})
    _add_destination(temp_db, url=server.url, max_tlp="AMBER")
    _add_job(temp_db, "j1", bundle_json=bundle, bundle_validation="validated", tlp_level="AMBER")

    results: list[dict] = []

    def run() -> None:
        results.append(_preview(temp_db_client))

    # Start one thread first and wait for it to get past client creation
    # (DNS is fast on localhost and releases the per-host slot).  Only then
    # start the second thread, so the two client creations do not race on the
    # per-host slot.  The two GraphQL requests are then in flight at the same
    # time against the slow server.
    threads = [Thread(target=run) for _ in range(2)]
    threads[0].start()

    deadline = _monotonic() + 5
    while len(server.hits) < 1 and _monotonic() < deadline:
        time.sleep(0.05)
    threads[1].start()

    for thread in threads:
        thread.join(timeout=30)

    assert len(results) == 2
    for result in results:
        assert result["objects"][0]["state"] == "joins", result
