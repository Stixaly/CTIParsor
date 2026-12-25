"""#1550 — a draft export whose destination fails while the draft is resolved
answers 502, never 500.

`export_opencti` caught only DraftUnsupportedError around the draft resolution: a
network failure, a DNS refusal or an unusable answer escaped as a 500.  The
resolution comes before any ledger row (ADR-0143), so the 502 writes none and
the same export can be asked again.
"""
# ruff: noqa: F811 - dev_allowlist, token_file and fake_opencti are fixtures imported
# from the other export tests and used as test arguments.
from __future__ import annotations

import httpx
import pytest

from api.opencti_client import DestinationError, OpenCTIClient, ResponseError, TokenError
from tests.test_issue_1146 import _job_and_dest, fake_opencti  # noqa: F401 - pytest fixture
from tests.test_opencti_export import dev_allowlist, token_file  # noqa: F401 - pytest fixtures


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


def _export(client, mode: str = "draft"):
    return client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti", "mode": mode})


def _ledger_rows(db) -> int:
    return db.get_conn().execute("SELECT COUNT(*) FROM export_jobs").fetchone()[0]


ERRORS = [
    httpx.ConnectError("connection\nrefused"),
    OSError("network is unreachable"),
    ResponseError("HTTP 503 from the destination"),
    TokenError("OPENCTI_TOKEN_FILE is empty"),
    DestinationError("cannot resolve host 'opencti.example'"),
]


@pytest.mark.parametrize("where", ["__init__", "ensure_draft"])
@pytest.mark.parametrize("error", ERRORS, ids=lambda e: type(e).__name__)
def test_a_failed_draft_resolution_is_502_without_a_ledger_row_and_can_be_retried(
        temp_db, temp_db_client, dev_allowlist, token_file, fake_opencti, monkeypatch, error, where):
    server = fake_opencti()
    _job_and_dest(temp_db, server)

    def boom(self, *args, **kwargs):
        raise error

    with monkeypatch.context() as broken:
        broken.setattr(OpenCTIClient, where, boom)
        resp = _export(temp_db_client)

    assert resp.status_code == 502, resp.text
    detail = resp.json()["detail"]
    assert detail["error"] == "draft_unavailable" and detail["destination"] == "opencti"
    assert detail["detail"].startswith(type(error).__name__)
    assert "\n" not in detail["detail"] and len(detail["detail"]) <= 600
    assert _ledger_rows(temp_db) == 0
    assert not server.object_mutations()

    retry = _export(temp_db_client)
    assert retry.status_code == 200, retry.text
    assert retry.json()["status"] == "delivered" and retry.json()["result"]["draft"]["id"]
    assert _ledger_rows(temp_db) == 1


def test_the_502_never_holds_the_token(temp_db, temp_db_client, dev_allowlist, token_file, fake_opencti,
                                       monkeypatch, caplog):
    _job_and_dest(temp_db, fake_opencti())
    seen: list[str] = []

    def echoes(self, name):
        seen.append(self._token)
        raise ResponseError(f"the destination refused the draft creation: Bearer {self._token}")

    monkeypatch.setattr(OpenCTIClient, "ensure_draft", echoes)
    resp = _export(temp_db_client)

    assert resp.status_code == 502, resp.text
    assert seen[0] not in resp.text and "[token]" in resp.json()["detail"]["detail"]
    assert seen[0] not in caplog.text


def test_an_unsupported_destination_is_still_409(temp_db, temp_db_client, dev_allowlist, token_file, fake_opencti):
    _job_and_dest(temp_db, fake_opencti(version="6.5.3"))
    resp = _export(temp_db_client)
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["error"] == "draft_not_supported"


def test_a_direct_export_whose_host_does_not_resolve_ends_failed_not_in_progress(
        temp_db, temp_db_client, dev_allowlist, token_file, fake_opencti, monkeypatch):
    """The client is built after the ledger row: its failure is a failed attempt.  It was a
    500 that left the row `pending`, so every retry was refused as "in progress"."""
    monkeypatch.setenv("OPENCTI_RETRY_BACKOFF_S", "0")
    _job_and_dest(temp_db, fake_opencti())

    def boom(self, *args, **kwargs):
        raise DestinationError("cannot resolve host 'opencti.example'")

    monkeypatch.setattr(OpenCTIClient, "__init__", boom)
    resp = _export(temp_db_client, mode="direct")

    assert resp.status_code == 502, resp.text
    row = temp_db.get_conn().execute("SELECT status, attempts, error FROM export_jobs").fetchone()
    assert row["status"] == "failed" and row["attempts"] == 3
    assert "cannot resolve host" in row["error"]


_OK_VERSION = {"data": {"about": {"version": "7.261215.0"}}}


@pytest.mark.parametrize("answers", [
    [{"errors": {"a": 1}}],
    [{"errors": "boom"}],
    [{"data": [1]}],
    [{"data": {"draftWorkspaces": 3}}],
    [{"data": {"draftWorkspaces": {"edges": 5}}}],
    [{"data": {"draftWorkspaces": {"edges": ["x"]}}}],
    [{"data": {"draftWorkspaces": {"edges": [{"node": 4}]}}}],
    [{"data": None}, {"errors": {"a": 1}}],
    [{"data": None}, {"data": [1]}],
    [{"data": None}, {"data": {"draftWorkspaceAdd": "x"}}],
], ids=str)
def test_a_malformed_draft_answer_is_a_response_error(monkeypatch, answers):
    """Every shape a destination can answer ends in a ResponseError (502, or the 409
    subclass), never in the KeyError/TypeError/AttributeError that was a 500."""
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1:8080")
    client = OpenCTIClient("http://127.0.0.1:8080", token="t0ken-value")
    queue = iter([_OK_VERSION, *answers])
    monkeypatch.setattr(client, "graphql", lambda *args, **kwargs: next(queue))
    with pytest.raises(ResponseError):
        client.ensure_draft("ctiparsor-export-x")


def test_a_token_echoed_across_the_truncation_limit_is_masked(monkeypatch):
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1:8080")
    client = OpenCTIClient("http://127.0.0.1:8080", token="t0ken-value")
    queue = iter([_OK_VERSION, {"errors": [{"message": "x" * 195 + "t0ken-value"}]}])
    monkeypatch.setattr(client, "graphql", lambda *args, **kwargs: next(queue))
    with pytest.raises(ResponseError) as caught:
        client.ensure_draft("ctiparsor-export-x")
    assert "t0ke" not in str(caught.value)
