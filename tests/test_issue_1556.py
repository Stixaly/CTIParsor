"""A TAXII batch whose outcome is unknown is not sent again blindly (#1556)."""
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from api import taxii_client as tc
from tests.test_taxii_client import _bundle, _default_handler, _json_resp, make_taxii_server  # noqa: F401

_OBJECTS = "/api1/collections/col-1/objects/"


class _Store:
    """A TAXII collection that does not deduplicate: `answers` says how each POST ends."""

    def __init__(self, *answers, readable=True, stores=lambda objs: objs):
        self.answers, self.readable, self.stores = list(answers), readable, stores
        self.held, self.posts, self.reads = [], [], []

    def __call__(self, hit):
        path = urlsplit(hit["path"])
        if path.path == "/api1/collections/":
            return _json_resp(200, {"collections": [{"id": "col-1", "title": "Main", "can_read": self.readable,
                                                     "can_write": True}]})
        if path.path != _OBJECTS:
            return _default_handler("col-1")(hit)
        if hit["method"] == "GET":
            query = parse_qs(path.query)
            self.reads.append(query)
            ids = query["match[id]"][0].split(",")
            return _json_resp(200, {"objects": [o for o in self.held if o["id"] in ids]})
        objs = json.loads(hit["body"])["objects"]
        self.posts.append([o["id"] for o in objs])
        answer = self.answers.pop(0) if self.answers else 200
        if answer in (429, 503):
            return _json_resp(answer, {"title": "Busy"})
        self.held += objs if answer == 200 else self.stores(objs)
        if answer != 200:
            return _json_resp(answer, {"title": "Lost"})
        return _default_handler("col-1")(hit)


def _push(server, **config):
    return tc.TaxiiClient(tc.TaxiiConfig(
        server_url=server.url, collection_id="col-1", dev_allowlist=("127.0.0.1",), retry_backoff_s=0.0,
        **{"max_attempts": 3, **config})).push_bundle(_bundle(n_indicators=3))


@pytest.mark.parametrize("status", [500, 502, 504])
@pytest.mark.parametrize("attempts", [1, 3])
def test_a_batch_stored_before_its_answer_was_lost_is_not_sent_again(make_taxii_server, status, attempts):  # noqa: F811
    store = _Store(status)
    result = _push(make_taxii_server(store), max_attempts=attempts)
    assert len(store.posts) == 1 and len(store.held) == 4
    assert (result.objects_sent, result.success_count, result.batches, result.status) == (4, 4, 1, "complete")


def test_only_the_objects_the_server_does_not_hold_are_sent_again(make_taxii_server):  # noqa: F811
    store = _Store(500, stores=lambda objs: objs[:3])
    result = _push(make_taxii_server(store))
    assert store.posts[1] == store.posts[0][3:]
    assert len(store.held) == 4 and result.success_count == 4


def test_an_older_version_of_an_object_does_not_count_as_held(make_taxii_server):  # noqa: F811
    store = _Store(500, stores=lambda objs: [{**objs[1], "modified": "2001-01-01T00:00:00.000Z"}])
    _push(make_taxii_server(store))
    assert store.posts[1] == store.posts[0]
    assert store.reads[0]["match[version]"] == ["all"]


def test_a_batch_that_cannot_be_checked_is_not_sent_again(make_taxii_server):  # noqa: F811
    store = _Store(500, readable=False)
    with pytest.raises(tc.TaxiiUpstreamError, match="may have stored this batch.*not sent again") as exc:
        _push(make_taxii_server(store))
    assert exc.value.status_code == 500 and len(store.posts) == 1


def test_what_is_still_missing_after_the_last_attempt_is_said(make_taxii_server):  # noqa: F811
    store = _Store(500, 500, stores=lambda objs: [])
    with pytest.raises(tc.TaxiiUpstreamError, match="does not hold 4 of the 4 objects"):
        _push(make_taxii_server(store), max_attempts=2)
    assert len(store.posts) == 2


@pytest.mark.parametrize("status", [429, 503])
def test_a_batch_the_server_did_not_take_is_sent_again_at_once(make_taxii_server, status):  # noqa: F811
    store = _Store(status)
    _push(make_taxii_server(store))
    assert len(store.posts) == 2 and store.reads == []


def test_a_lost_connection_does_not_reach_the_next_address(make_taxii_server, monkeypatch):  # noqa: F811
    """The server stored the batch and closed the connection: no second POST, at any address."""
    store = _Store()
    server = make_taxii_server(store)
    real, lost = tc.TaxiiClient._send_once, []

    def send(self, dest, ip, method, *args):
        answer = real(self, dest, ip, method, *args)
        if method == "POST" and not lost:
            lost.append(ip)
            raise ConnectionResetError("closed")
        return answer

    monkeypatch.setattr(tc.TaxiiClient, "_send_once", send)
    result = _push(server)
    assert len(store.posts) == 1 and result.success_count == 4


def test_a_connection_that_never_opened_is_tried_again(make_taxii_server, monkeypatch):  # noqa: F811
    """A connect timeout is a TimeoutError too, but nothing left: retried without asking anything."""
    store = _Store()
    server = make_taxii_server(store)
    connection = tc._PinnedTransport.handle_request.__globals__["_PinnedHTTPConnection"]
    real, late = connection.connect, []

    def connect(self):
        if store.posts == [] and len(server.hits) == 2 and not late:      # after discovery and the collection
            late.append(1)
            raise TimeoutError("timed out")
        return real(self)

    monkeypatch.setattr(connection, "connect", connect)
    assert _push(server).success_count == 4
    assert late and len(store.posts) == 1 and store.reads == []


def test_a_time_written_with_other_digits_is_the_same_version(make_taxii_server):  # noqa: F811
    def rewrite(objs):
        return [{**o, "modified": o["modified"].replace(".000Z", "Z")} if "modified" in o else o for o in objs]

    store = _Store(500, stores=rewrite)
    _push(make_taxii_server(store))
    assert any(o.get("modified", "").endswith("0Z") and ".000" not in o["modified"] for o in store.held)
    assert len(store.posts) == 1


def test_a_server_that_does_not_filter_is_not_read_whole(make_taxii_server):  # noqa: F811
    store = _Store(500)

    def endless(hit):
        if hit["method"] == "GET" and urlsplit(hit["path"]).path == _OBJECTS:
            store.reads.append(1)
            return _json_resp(200, {"objects": [], "more": True, "next": str(len(store.reads))})
        return store(hit)

    with pytest.raises(tc.TaxiiUpstreamError, match="not sent again"):
        _push(make_taxii_server(endless))
    assert len(store.reads) == tc._PAGES_PER_READ and len(store.posts) == 1
