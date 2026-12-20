"""Issue #1187: the OpenCTI push requires a validated bundle — like the preview (#1142, ADR-0136).

POST /api/jobs/{job_id}/export/opencti refuses a stored bundle whose Stage 5
verdict is not `validated` (`unverified`, `unknown`, or none recorded) with a
409 carrying the verdict — before any network call and without writing an
`export_jobs` row.

On the base commit only an `invalid` bundle was refused there, so an
unverified bundle was pushed to the destination: these tests fail on that
base with the 200 the loopback destination answers.

The destination is a loopback recorder (the push tests' pattern): no real
network is ever touched.
"""
from __future__ import annotations

import json

import pytest

from tests import test_opencti_export
from tests.test_opencti_export import _add_destination, _add_job, _graphql_ok, _sid

_reset_limiter = test_opencti_export._reset_limiter
dev_allowlist = test_opencti_export.dev_allowlist
make_server = test_opencti_export.make_server
token_file = test_opencti_export.token_file

PUSH = "/api/jobs/j1/export/opencti"
PREVIEW = "/api/jobs/j1/export/opencti/preview"
BODY = {"destination": "opencti"}


@pytest.fixture(autouse=True)
def _setup(_reset_limiter, dev_allowlist, token_file):
    """The push tests' fixtures: limiter reset, loopback allowlist, token file."""


def _object(kind, name, **fields):
    return {"id": _sid(kind, name), "type": kind, "name": name, **fields}


@pytest.fixture()
def register(temp_db, make_server):
    """One job holding a one-object bundle, and one loopback destination that
    records every call it receives.

    `verdict` is stored as jobs.bundle_validation (None leaves the column NULL,
    i.e. the `unknown` verdict); `errors` is stored as bundle_validation_errors.
    """

    def create(verdict, *, errors=None, bundle=None):
        server = make_server({"/graphql": _graphql_ok()})
        if bundle is None:
            bundle = json.dumps({"type": "bundle", "objects": [
                _object("identity", "Test Org", identity_class="organization")]})
        _add_destination(temp_db, url=server.url, max_tlp="RED")
        cols = {"bundle_json": bundle, "tlp_level": "AMBER"}
        if verdict is not None:
            cols["bundle_validation"] = verdict
        if errors is not None:
            cols["bundle_validation_errors"] = errors
        _add_job(temp_db, "j1", **cols)
        return server, bundle

    return create


@pytest.mark.parametrize("verdict", ["unverified", "unknown", None],
                         ids=["unverified", "unknown", "no-verdict-recorded"])
def test_push_refuses_a_non_validated_bundle_before_any_network(temp_db, temp_db_client, register, verdict):
    server, _ = register(verdict)
    r = temp_db_client.post(PUSH, json=BODY)
    assert r.status_code == 409, r.text
    # the 409 carries Stage 5's verdict
    assert r.json()["detail"]["validation"] == (verdict or "unknown")
    # refused before any network call: the loopback destination saw nothing
    assert server.hits == []
    # ...and without writing an export_jobs row (neither via the ledger API nor in the table)
    assert temp_db_client.get("/api/jobs/j1/export").json() == []
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT count(*) AS n FROM export_jobs").fetchone()["n"] == 0


def test_push_of_an_invalid_bundle_still_carries_the_errors(temp_db, temp_db_client, register):
    server, _ = register("invalid", errors=json.dumps(["bad id"]))
    r = temp_db_client.post(PUSH, json=BODY)
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == {"validation": "invalid", "errors": ["bad id"]}
    assert server.hits == []
    assert temp_db_client.get("/api/jobs/j1/export").json() == []


def test_push_of_a_validated_bundle_still_pushes(temp_db, temp_db_client, register):
    server, _ = register("validated")
    r = temp_db_client.post(PUSH, json=BODY)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "delivered"
    assert server.hits                      # the push did reach the (loopback) destination
    assert len(temp_db_client.get("/api/jobs/j1/export").json()) == 1


def test_preview_and_push_refuse_the_same_verdict_the_same_way(temp_db, temp_db_client, register):
    server, _ = register("unverified")
    for path in (PUSH, PREVIEW):
        r = temp_db_client.post(path, json=BODY)
        assert r.status_code == 409, r.text
        assert r.json()["detail"]["validation"] == "unverified"
    assert server.hits == []
