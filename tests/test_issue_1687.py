"""The invariant audits (#1687): a check that raises is a FAIL, so the exit status
sees it. Only a table or column that is pre-checked as absent stays a SKIP."""
from __future__ import annotations

from typing import cast

import pytest

from api.db import DB_ERRORS
from api.db_backend import DBConnection
from scripts import audit_bundle_invariants as bundle_audit
from scripts import audit_store_invariants as store_audit


class _LostConnection:
    """A connection whose every query fails, as when the server goes away mid-audit."""

    def execute(self, *args, **kwargs):
        raise DB_ERRORS[0]("connection lost")


def test_a_database_error_during_a_store_check_is_a_failure():
    finding = store_audit.check_figure_span_overlap(cast(DBConnection, _LostConnection()))

    assert finding.status == "FAIL"
    assert finding.severity == "error"


def test_a_bundle_check_that_raises_is_a_failure(monkeypatch):
    def unexpected(bundle):
        raise RuntimeError("unexpected shape")

    monkeypatch.setattr(bundle_audit, "_objects", unexpected)
    bundles = [("job", {"type": "bundle", "id": "bundle--1", "objects": []})]

    finding = bundle_audit.check_object_id_unique(bundles)

    assert finding.status == "FAIL"
    assert "unexpected shape" in finding.detail


@pytest.mark.parametrize("name", ["check_object_id_unique", "check_orphan_objects"])
def test_a_clean_bundle_still_passes(name):
    bundles = [("job", {"type": "bundle", "id": "bundle--1", "objects": []})]

    finding = getattr(bundle_audit, name)(bundles)

    assert finding.status == "OK"
