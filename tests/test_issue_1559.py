"""Only case-insensitive values are lower-cased when bundles are compared (#1559).

`_normalize_string` lower-cased every string holding a `.` or an `@` with no space, so a malware
name such as `Emotet.V2` matched `emotet.v2`, and a file name such as `Report.pdf` did too. The
docstring says only hashes, domains, URLs, e-mail addresses and IP literals are case-insensitive.
"""
from __future__ import annotations

from api.bundle_compare import compare_bundles


def _bundle(obj: dict) -> dict:
    return {"type": "bundle", "objects": [{"id": "x--1", **obj}]}


def test_a_name_that_differs_only_in_case_is_not_the_same_object_issue_1559():
    result = compare_bundles(_bundle({"type": "malware", "name": "Emotet.V2"}),
                             _bundle({"type": "malware", "name": "emotet.v2"}))
    assert sorted(d["kind"] for d in result["differences"]) == ["added", "removed"]


def test_a_domain_value_that_differs_only_in_case_is_the_same_object_issue_1559():
    result = compare_bundles(_bundle({"type": "domain-name", "value": "Evil.COM"}),
                             _bundle({"type": "domain-name", "value": "evil.com"}))
    assert result["differences"] == []
