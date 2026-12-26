# tests/test_issue_1570.py
"""#1570: a job whose stored TLP is outside the vocabulary (a legacy row) is refused
with 409 on the OpenCTI push too, as the preview already does — never a 500."""
# ruff: noqa: F811 - token_file and dev_allowlist are the fixtures of
# tests/test_opencti_export.py, imported below and used as arguments here
from __future__ import annotations

from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    BUNDLE_JSON,
    _add_destination,
    _add_job,
    dev_allowlist,
    token_file,
)


def test_push_refuses_an_unrecognized_stored_tlp_with_409(temp_db, temp_db_client, token_file, dev_allowlist):
    # written straight to the table: a legacy row that clean_tlp would never store
    _add_job(temp_db, "j-legacy", status="completed", bundle_json=BUNDLE_JSON, bundle_validation="validated",
             tlp_level="TLP:RED-LEGACY")
    _add_destination(temp_db, "opencti", "http://127.0.0.1:4000", "RED")

    r = temp_db_client.post("/api/jobs/j-legacy/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 409, r.text
    assert temp_db_client.get("/api/jobs/j-legacy/export").json() == []
