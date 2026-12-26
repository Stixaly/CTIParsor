# tests/test_issue_1554.py
"""#1554: a malformed URL from a hostile TAXII server (discovered API root, redirect
Location) is a TaxiiResponseError (a 502), never a raw ValueError (a 500)."""
# ruff: noqa: F811 - make_taxii_server is the fixture of
# tests/test_taxii_client.py, imported below and used as arguments here
from __future__ import annotations

import pytest

from api.taxii_client import TaxiiClient, TaxiiConfig, TaxiiResponseError
from tests.test_taxii_client import (  # noqa: F401 - pytest fixtures, used as arguments below
    _default_handler,
    _json_resp,
    make_taxii_server,
)


def _config(server_url: str) -> TaxiiConfig:
    return TaxiiConfig(server_url=server_url, collection_id="col-1",
                       dev_allowlist=("127.0.0.1",), retry_backoff_s=0.0)


@pytest.mark.parametrize("default", ["http://[bad/api1/"])
def test_malformed_discovered_root_is_a_response_error(make_taxii_server, default):
    def handle(hit: dict):
        if hit["method"] == "GET" and hit["path"] == "/taxii2/":
            return _json_resp(200, {"title": "Demo", "default": default, "api_roots": []})
        return _default_handler("col-1")(hit)

    srv = make_taxii_server(handle)
    with pytest.raises(TaxiiResponseError):
        TaxiiClient(_config(srv.url)).discover()


@pytest.mark.parametrize("location", ["http://[bad/x", "http://127.0.0.1:99999/x"])
def test_malformed_redirect_location_is_a_response_error(make_taxii_server, location):
    srv = make_taxii_server(lambda hit: (302, {"Location": location}, b""))
    cfg = TaxiiConfig(server_url=srv.url, collection_id="col-1", api_root="/api1/",
                      dev_allowlist=("127.0.0.1",), retry_backoff_s=0.0)
    with pytest.raises(TaxiiResponseError):
        TaxiiClient(cfg).get_collection(f"{srv.url}/api1", "col-1")


def test_a_non_ascii_header_does_not_fail_the_request(make_taxii_server):
    def handle(hit: dict):
        status, headers, body = _default_handler("col-1")(hit)
        return status, {**headers, "X-City": "Montr\xe9al"}, body

    srv = make_taxii_server(handle)
    cfg = _config(srv.url)
    assert TaxiiClient(cfg).get_collection(f"{srv.url}/api1", "col-1").id == "col-1"


def test_a_non_ascii_redirect_is_a_response_error(make_taxii_server):
    srv = make_taxii_server(lambda hit: (302, {"Location": "http://h\xe9/x"}, b""))
    with pytest.raises(TaxiiResponseError):
        TaxiiClient(_config(srv.url)).get_collection(f"{srv.url}/api1", "col-1")


def test_a_lone_surrogate_in_the_discovered_root_is_a_response_error(make_taxii_server):
    def handle(hit: dict):
        if hit["method"] == "GET" and hit["path"] == "/taxii2/":
            return 200, {"Content-Type": "application/taxii+json;version=2.1"}, \
                b'{"title": "Demo", "default": "/a\\ud800/", "api_roots": []}'
        return _default_handler("col-1")(hit)

    srv = make_taxii_server(handle)
    with pytest.raises(TaxiiResponseError):
        client = TaxiiClient(_config(srv.url))
        client.get_collection(client.discover(), "col-1")


def test_a_lone_surrogate_in_the_next_cursor_is_a_response_error(make_taxii_server):
    srv = make_taxii_server(lambda hit: (
        200, {"Content-Type": "application/taxii+json;version=2.1"},
        b'{"objects": [], "more": true, "next": "\\ud800"}'))
    with pytest.raises(TaxiiResponseError):
        TaxiiClient(_config(srv.url)).get_objects(f"{srv.url}/api1", "col-1")
