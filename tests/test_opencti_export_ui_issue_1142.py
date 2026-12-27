"""Issue #1142, lot 2: the analyst picks a destination from the review page,
previews, then exports.  The API offers a short destination list and refuses a
push whose bundle changed since the preview."""

from __future__ import annotations

import hashlib
import json
import os

import pytest

# Helpers live next to the export route tests.  The fixtures below are redefined
# here (repo convention, see tests/test_secrev_1092_export_result_cap.py):
# pytest does not share fixtures across modules, and token_file/dev_allowlist/
# make_server are module-local in tests/test_opencti_export.py.
from tests.test_opencti_export import (
    _add_destination,
    _add_job,
    _graphql_ok,
    _Recorder,
)

PATH_LIST = "/api/export/opencti-destinations"
PATH_PUSH = "/api/jobs/j1/export/opencti"
BODY_PUSH = {"destination": "opencti"}


def _bundle(name: str = "t") -> bytes:
    return json.dumps({
        "type": "bundle",
        "id": f"bundle--{name}",
        "objects": [
            {"type": "indicator", "id": f"indicator--{name}", "name": f"indicator {name}",
             "pattern": "[ipv4-addr:value = '1.2.3.4']",
             "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00.000Z"},
        ],
    }).encode()


def _sha(bundle: bytes) -> str:
    return hashlib.sha256(bundle).hexdigest()


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture()
def token_file(tmp_path, monkeypatch):
    """OPENCTI_TOKEN_FILE pointing at a chmod 600 file holding a test token."""
    path = tmp_path / "opencti_token"
    path.write_text("test-token-0123456789\n")
    os.chmod(path, 0o600)
    monkeypatch.setenv("OPENCTI_TOKEN_FILE", str(path))
    return path


@pytest.fixture()
def dev_allowlist(monkeypatch):
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("OPENCTI_RETRY_BACKOFF_S", "0")
    monkeypatch.setenv("OPENCTI_TIMEOUT_S", "5")


@pytest.fixture()
def make_server():
    servers: list[_Recorder] = []

    def make(routes) -> _Recorder:
        server = _Recorder(routes)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


# ── The short destination list an analyst may choose from ─────────────────────

def test_list_analyst_sees_names_only(temp_db, auth_client, make_user, sign_in):
    _add_destination(temp_db, "opencti", "https://opencti.example.org", "RED")
    reader = make_user("reader", "rick")
    analyst = make_user("analyst", "amy")
    # reader: 403
    assert auth_client.get(PATH_LIST, headers=sign_in(reader)).status_code == 403
    # analyst: 200, {name, max_tlp, max_pap} only, sorted by name
    r = auth_client.get(PATH_LIST, headers=sign_in(analyst))
    assert r.status_code == 200, r.text
    got = r.json()
    assert got == [{"name": "opencti", "max_tlp": "RED", "max_pap": "AMBER"}]
    for d in got:
        assert set(d) == {"name", "max_tlp", "max_pap"}, d
    # empty DB -> []
    with temp_db.get_conn() as conn:
        conn.execute("DELETE FROM export_destinations")
        conn.commit()
    r = auth_client.get(PATH_LIST, headers=sign_in(analyst))
    assert r.status_code == 200
    assert r.json() == []


def test_list_reader_gets_403(temp_db, auth_client, make_user, sign_in):
    """The review page hides the button from readers (TopChrome gates on
    readOnly); the route enforces it whatever the client does (#1142)."""
    _add_destination(temp_db, "opencti", "https://opencti.example.org", "RED")
    reader = make_user("reader", "rick")
    analyst = make_user("analyst", "amy")
    r = auth_client.get(PATH_LIST, headers=sign_in(reader))
    assert r.status_code == 403, r.text
    # control: the same call as an analyst answers 200, so the 403 is the role's
    assert auth_client.get(PATH_LIST, headers=sign_in(analyst)).status_code == 200


def test_list_without_destinations_is_an_empty_array(temp_db, auth_client, make_user, sign_in):
    """No administered destination: [] and not an error — the dialog then shows
    its 'ask an administrator' state (#1142)."""
    with temp_db.get_conn() as conn:
        conn.execute("DELETE FROM export_destinations")
        conn.commit()
    analyst = make_user("analyst", "amy")
    r = auth_client.get(PATH_LIST, headers=sign_in(analyst))
    assert r.status_code == 200, r.text
    assert r.json() == []


# ── The push refuses a bundle that changed since the preview ──────────────────

def test_push_with_matching_sha_exports(dev_allowlist, make_server, temp_db,
                                        temp_db_client, token_file):
    server = make_server({"/graphql": _graphql_ok()})
    _add_destination(temp_db, "opencti", f"http://127.0.0.1:{server.port}", "RED")
    bundle = _bundle("t")
    _add_job(temp_db, "j1", bundle_json=bundle.decode(), bundle_validation="validated",
             tlp_level="AMBER")
    body = {**BODY_PUSH, "bundle_sha256": _sha(bundle)}
    r = temp_db_client.post(PATH_PUSH, json=body)
    assert r.status_code == 200, r.text
    [hit] = server.hits
    assert hit["path"] == "/graphql"


def test_push_with_different_sha_is_409_before_network(dev_allowlist, make_server,
                                                      temp_db, temp_db_client, token_file):
    server = make_server({"/graphql": _graphql_ok()})
    _add_destination(temp_db, "opencti", f"http://127.0.0.1:{server.port}", "RED")
    bundle = _bundle("t")
    _add_job(temp_db, "j1", bundle_json=bundle.decode(), bundle_validation="validated",
             tlp_level="AMBER")
    body = {**BODY_PUSH, "bundle_sha256": "0" * 64}
    r = temp_db_client.post(PATH_PUSH, json=body)
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == "the bundle changed since the preview; preview again"
    assert server.hits == []                      # nothing reached the destination
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT count(*) AS n FROM export_jobs").fetchone()["n"] == 0


def test_push_with_bad_sha_is_422(temp_db, temp_db_client):
    _add_destination(temp_db, "opencti", "https://opencti.example.org", "RED")
    _add_job(temp_db, "j1", bundle_json="{}", bundle_validation="validated", tlp_level="AMBER")
    for bad in ("not-hex", "0" * 63, "0" * 65, "0" * 64 + "g"):
        r = temp_db_client.post(PATH_PUSH, json={**BODY_PUSH, "bundle_sha256": bad})
        assert r.status_code == 422, (bad, r.text)
