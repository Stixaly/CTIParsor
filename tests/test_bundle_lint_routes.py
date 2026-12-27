import json

import pytest

from tests import test_bundle_ledger
from tests.test_jobs_routes import _add_job

_PATH = "/api/jobs/lint-job/bundle/lint"


def test_reader_can_check_the_stored_bundle(auth_client, temp_db, make_user, sign_in):
    bundle = {"type": "bundle", "objects": [{"type": "report", "id": "report--a", "object_refs": ["tool--b"]}]}
    _add_job(temp_db, "lint-job", bundle_json=json.dumps(bundle), bundle_validation="validated",
             bundle_ledger_json='{"version":1,"objects":{},"relationships":[]}')
    sign_in(make_user("reader"))
    response = auth_client.get(_PATH)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "findings": [{"rule": "L01", "severity": "warning",
                      "message": "object_refs points to missing object 'tool--b'.", "object_ids": ["report--a"]}],
        "counts": {f"L{i:02}": int(i == 1) for i in range(1, 10)},
        "truncated": {f"L{i:02}": False for i in range(1, 10)},
        "not_evaluated": {}, "skipped_objects": 0, "unparsable_dates": 0,
    }


@pytest.mark.parametrize(("malformed_json", "reason"), [
    ('{"type":"bundle","objects":{}}', "objects is not a list"),
    ('{"type":"bundle"}', "objects is missing"),
    ('[]', "bundle is not an object"),
])
def test_lint_api_distinguishes_unreadable_bundle_from_an_empty_bundle(
    auth_client, temp_db, make_user, sign_in, malformed_json, reason,
):
    ledger_json = '{"version":1,"objects":{},"relationships":[]}'
    _add_job(temp_db, "empty-963", bundle_json='{"type":"bundle","objects":[]}', bundle_ledger_json=ledger_json)
    _add_job(temp_db, "lint-job", bundle_json=malformed_json, bundle_ledger_json=ledger_json)
    sign_in(make_user("reader"))
    empty = auth_client.get("/api/jobs/empty-963/bundle/lint")
    malformed = auth_client.get(_PATH)
    assert empty.status_code == malformed.status_code == 200
    assert "bundle_error" not in empty.json()
    payload = malformed.json()
    assert payload["bundle_error"] == reason
    assert payload["findings"] == []
    assert payload["not_evaluated"] == dict.fromkeys(empty.json()["counts"], reason)


def test_lint_evaluates_all_rules_for_a_finalized_bundle(temp_db, temp_db_client):
    test_bundle_ledger.test_finalize_stores_the_ledger_and_the_api_serves_it(temp_db, temp_db_client)
    response = temp_db_client.get("/api/jobs/job-ledger/bundle/lint")
    assert response.status_code == 200
    assert response.json()["not_evaluated"] == {}
    assert "bundle_error" not in response.json()


@pytest.mark.parametrize(("columns", "status", "detail"), [
    (None, 404, "Job not found"),
    ({}, 404, "Bundle not yet available"),
    ({"bundle_json": "{", "bundle_validation": "validated"}, 500, "Bundle JSON is corrupted"),
    ({"bundle_json": "{}", "bundle_validation": "invalid", "bundle_validation_errors": '["bad ref"]'},
     409, {"validation": "invalid", "errors": ["bad ref"]}),
])
def test_lint_read_failures(auth_client, temp_db, make_user, sign_in, columns, status, detail):
    if columns is not None:
        _add_job(temp_db, "lint-job", **columns)
    sign_in(make_user("reader"))
    response = auth_client.get(_PATH)
    assert response.status_code == status
    assert response.json()["detail"] == detail


@pytest.mark.parametrize("ledger_json", [None, "{", '{"version":1,"objects":false,"relationships":[]}'])
def test_lint_remains_available_with_a_missing_or_malformed_ledger(
    auth_client, temp_db, make_user, sign_in, ledger_json,
):
    _add_job(temp_db, "lint-job", bundle_json='{"objects":[]}', bundle_ledger_json=ledger_json)
    sign_in(make_user("reader"))
    response = auth_client.get(_PATH)
    assert response.status_code == 200
    assert set(response.json()["not_evaluated"]) == {"L04", "L08"}


def test_lint_requires_a_session(auth_client):
    assert auth_client.get(_PATH).status_code == 401


def test_lint_request_limit(auth_client, temp_db, make_user, sign_in):
    _add_job(temp_db, "lint-job", bundle_json="{}")
    sign_in(make_user("reader"))
    for _ in range(10):
        assert auth_client.get(_PATH).status_code == 200
    assert auth_client.get(_PATH).status_code == 429
