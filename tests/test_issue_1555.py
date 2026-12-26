# tests/test_issue_1555.py
"""#1555: a 200 GraphQL answer whose `errors` field has an unexpected shape is a
per-object refusal, never an unhandled TypeError or KeyError."""
# ruff: noqa: F811 - dev_allowlist and make_server are the fixtures of
# tests/test_opencti_export.py, imported below and used as arguments here
from __future__ import annotations

import json

import pytest

from api.opencti_client import OpenCTIClient
from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    _tiny_bundle,
    dev_allowlist,
    make_server,
)


@pytest.mark.parametrize("errors", [42, {"x": 1}, "boom", [42], [{"message": "m"}]])
def test_malformed_errors_field_is_a_refusal(dev_allowlist, make_server, errors):
    body = json.dumps({"data": {"stixDomainObjectAdd": None}, "errors": errors}).encode()
    server = make_server({"/graphql": (200, {"Content-Type": "application/json"}, body)})
    client = OpenCTIClient(server.url, token="t", timeout_s=5, max_response_bytes=10_000)
    result = client.push_bundle(_tiny_bundle())
    assert result["imported"] == []
    assert len(result["refused"]) == 1
