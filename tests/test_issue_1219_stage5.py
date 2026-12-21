"""#1219 point 2 — the two schema-independent checks of `validate_bundle` run
even when the STIX JSON schemas are missing.

Before the fix, a missing schema directory returned UNVERIFIED before the
"objects must be a list" check (#785) and the "extension name" check, so a
bundle those checks refuse was reported unverified instead of invalid."""
from __future__ import annotations

import json

import pytest

import pipeline.stage5_validation as stage5_validation
from pipeline.stage5_validation import INVALID, UNVERIFIED, validate_bundle

BUNDLE_ID = "bundle--00000000-0000-4000-8000-000000000000"

_INDICATOR = {
    "type": "indicator",
    "id": "indicator--00000000-0000-4000-8000-000000000001",
    "pattern": "[ipv4-addr:value = '1.2.3.4']",
    "pattern_type": "stix",
    "valid_from": "2024-06-15T00:00:00Z",
}


@pytest.fixture
def no_schemas(monkeypatch):
    """The schemas are absent and cannot be installed (a read-only package dir)."""
    monkeypatch.setattr(stage5_validation, "_schemas_installed", lambda: False)
    monkeypatch.setattr(stage5_validation, "install_schemas", lambda dest=None: False)
    monkeypatch.setattr(stage5_validation, "_missing_reported", False)


def _bundle(objects) -> str:
    return json.dumps({"type": "bundle", "id": BUNDLE_ID, "objects": objects})


def test_objects_not_a_list_is_invalid_even_without_schemas(no_schemas):
    """#785 without the schemas: the check needs no schema, so it must not be
    skipped behind the UNVERIFIED early return."""
    result = validate_bundle(_bundle({"not": "a list"}), quiet=True)

    assert result.status == INVALID
    assert any("objects" in e for e in result.errors)


def test_a_refused_extension_key_is_invalid_even_without_schemas(no_schemas):
    obj = {**_INDICATOR, "extensions": {"not an extension name": {"x": 1}}}
    result = validate_bundle(_bundle([obj]), quiet=True)

    assert result.status == INVALID
    assert any("extensions" in e for e in result.errors)


def test_a_well_formed_bundle_is_still_unverified_without_schemas(no_schemas):
    """No regression: a bundle the schema-independent checks accept keeps the
    UNVERIFIED verdict when the schemas are missing."""
    result = validate_bundle(_bundle([_INDICATOR]), quiet=True)

    assert result.status == UNVERIFIED
