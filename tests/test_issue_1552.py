# tests/test_issue_1552.py
"""#1552: a malformed redirect Location from a destination is a refusal of the
destination (ResponseError, a 502 on the route), never a raw ValueError (a 500)."""
# ruff: noqa: F811 - dev_allowlist and make_server are the fixtures of
# tests/test_opencti_export.py, imported below and used as arguments here
from __future__ import annotations

import pytest

from api.opencti_client import OpenCTIClient, ResponseError
from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    _tiny_bundle,
    dev_allowlist,
    make_server,
)


@pytest.mark.parametrize("location", [
    "http://[bad/graphql",                  # invalid IPv6 literal: urljoin raises ValueError
    "http://127.0.0.1:99999/graphql",       # port out of range: _cross_origin reads .port
])
def test_malformed_redirect_location_is_a_response_error(dev_allowlist, make_server, location):
    server = make_server({"/graphql": (302, {"Location": location}, b"")})
    client = OpenCTIClient(server.url, token="t", timeout_s=5, max_response_bytes=10_000)
    with pytest.raises(ResponseError):
        client.push_bundle(_tiny_bundle())


def test_a_non_ascii_header_does_not_fail_the_push(dev_allowlist, make_server):
    server = make_server({"/graphql": (302, {"Location": "http://h\xe9/x"}, b"")})
    client = OpenCTIClient(server.url, token="t", timeout_s=5, max_response_bytes=10_000)
    with pytest.raises(ResponseError):
        client.push_bundle(_tiny_bundle())
