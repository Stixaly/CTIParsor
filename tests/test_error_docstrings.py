"""The internal exceptions of the API and the pipeline say when they are raised and what the
caller answers (#662).  The table "Internal errors and their answers" in docs/api.md names each of them."""
from __future__ import annotations

import ast
import importlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Module -> the exception classes it defines and that the table in docs/api.md documents.
DOCUMENTED = {
    "api.auth.store": ("AuthError", "UsernameTakenError", "LastAdminError"),
    "api.auth.config": ("AuthConfigError",),
    "api.auth.oidc": ("OidcError",),
    "api.migrate": ("MigrationError",),
    "pipeline.baseline_stix": ("BaselineError",),
    "pipeline.inbox_drop": ("InboxLayoutError",),
    "pipeline.model_pins": ("ModelIntegrityError",),
    "api.worker": ("BundleInvalidError", "FinalizeOvertaken"),
    "pipeline.web_capture": ("CaptureError", "CaptureUnavailable"),
    "api.export_signing": ("SigningError",),
    "api.opencti_client": ("DestinationError", "TokenError", "ResponseError", "DraftUnsupportedError"),
    "api.taxii_client": (
        "TaxiiError", "TaxiiConfigError", "TaxiiAuthError", "TaxiiDestinationError",
        "TaxiiTlpError", "TaxiiBundleError", "TaxiiResponseError",
        "TaxiiCollectionError", "TaxiiUpstreamError", "TaxiiTlsError",
    ),
}

# A class whose name ends in Error but which is not an exception: a Pydantic response model.
NOT_EXCEPTIONS = {"FileError"}  # api/response_models/settings.py


@pytest.mark.parametrize(("module", "name"), [(m, n) for m, names in DOCUMENTED.items() for n in names])
def test_each_internal_exception_has_a_docstring(module, name):
    cls = getattr(importlib.import_module(module), name)
    assert issubclass(cls, BaseException)
    assert cls.__doc__ and cls.__doc__.strip(), f"{module}.{name} has no docstring"


def test_the_table_in_the_api_docs_names_each_documented_exception():
    docs = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    section = docs.split("## Internal errors and their answers", 1)[1]
    missing = [n for names in DOCUMENTED.values() for n in names if f"`{n}`" not in section]
    assert missing == []


def test_every_error_class_of_the_api_and_the_pipeline_is_listed():
    """A new top-level `*Error` or `*Exception` class in api/ or pipeline/ fails this test until it is
    added to DOCUMENTED, with a docstring (the first test checks that)."""
    found: set[str] = set()
    for folder in ("api", "pipeline"):
        for path in (ROOT / folder).rglob("*.py"):
            if "opencti_snort" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception")):
                    found.add(node.name)
    # CaptureUnavailable is a subclass of CaptureError and does not carry the suffix; it is listed above.
    listed = {n for names in DOCUMENTED.values() for n in names if n.endswith(("Error", "Exception"))}
    assert found - NOT_EXCEPTIONS == listed


# ── Doc drift guards: docs/api.md and docs/web-ui.md against their sources of truth ──
# #1205 (finalize: 202 by default, 200/409 only with ?sync=1, plus GET /api/jobs/{id}/bundle/status),
# #1206 (seven SSE events; five review view modes), #1211 (completion reference defaults to false).
# This file is the one that already reads docs/api.md, so the guards live here.

API_MD = ROOT / "docs" / "api.md"
WEB_UI_MD = ROOT / "docs" / "web-ui.md"


def _route_row(docs: str, path: str) -> str:
    """The one row of the routes table whose path cell is exactly `path`."""
    pattern = re.compile(r"^\| `(?:GET|POST|PUT|PATCH|DELETE)` \| `" + re.escape(path) + r"` \|")
    rows = [ln for ln in docs.splitlines() if pattern.match(ln)]
    assert len(rows) == 1, f"expected one route row for {path}, found {len(rows)}"
    return rows[0]


def _contract_entries(name: str) -> dict:
    return json.loads((ROOT / "contract" / name).read_text(encoding="utf-8"))["entries"]


def test_finalize_row_documents_the_202_default_and_the_sync_200_issue_1205():
    row = _route_row(API_MD.read_text(encoding="utf-8"), "/api/jobs/{id}/finalize")
    base = "POST /api/jobs/{}/finalize"
    entries = _contract_entries("openapi.json")
    # the contract: ?sync defaults to false, so the default answer is 202 with the job's revisions …
    assert entries[f"{base} param:query:sync"]["default"] is False
    for field in ("status", "review_revision", "bundle_review_revision", "bundle_stale"):
        assert f"{base} response:202.{field}" in entries
    assert "202 `{ status, review_revision, bundle_review_revision, bundle_stale }`" in row
    # … and 200 with the bundle fields only with ?sync=1, the mode in which the rebuild's 409s land
    for field in ("status", "bundle_size", "validation", "export_mode"):
        assert f"{base} response:200.{field}" in entries
    assert "200 `{ status, bundle_size, validation, export_mode }`" in row
    assert "`?sync=1`" in row and "only with `?sync=1`" in row and "409" in row


def test_bundle_status_route_is_in_the_routes_table_issue_1205():
    row = _route_row(API_MD.read_text(encoding="utf-8"), "/api/jobs/{id}/bundle/status")
    base = "GET /api/jobs/{}/bundle/status"
    entries = _contract_entries("openapi.json")
    assert f"{base} response:200" in entries
    for field in ("review_revision", "bundle_review_revision", "bundle_stale"):
        assert f"{base} response:200.{field}" in entries
        assert field in row
    assert "404" in row


def test_progress_row_lists_every_sse_event_of_the_contract_issue_1206():
    row = _route_row(API_MD.read_text(encoding="utf-8"), "/api/jobs/{id}/progress")
    entries = _contract_entries("formats.json")
    events = sorted(k.split("sse event ", 1)[1] for k in entries if k.startswith("sse event "))
    assert len(events) == 7
    for event in events:
        assert f"`{event}`" in row
    # the events the contract marks stored are exactly STORED_EVENTS of api/db.py
    from api.db import STORED_EVENTS

    stored = sorted(k.split("sse event ", 1)[1] for k, v in entries.items()
                    if k.startswith("sse event ") and v.get("stored"))
    assert sorted(STORED_EVENTS) == stored


def test_web_ui_documents_the_five_view_modes_issue_1206():
    web = WEB_UI_MD.read_text(encoding="utf-8")
    assert "Five view modes" in web
    review = (ROOT / "frontend" / "src" / "pages" / "Review.tsx").read_text(encoding="utf-8")
    tab_ids = re.findall(r"\{ id: '(\w+)',", review)
    assert tab_ids == ["text", "preview", "source", "detections", "table"]
    for tab in tab_ids:
        assert f"**{tab.capitalize()}** |" in web


def test_completion_table_matches_the_stage4b_defaults_issue_1211():
    from pipeline.stage4b_graph_completion import _DEFAULTS

    docs = API_MD.read_text(encoding="utf-8")
    table = docs.split("| Flag | Default |", 1)[1]
    row = next(ln for ln in table.splitlines() if ln.startswith("| `reference` |"))
    default = row.split("|")[2].strip()
    assert default == f"`{json.dumps(_DEFAULTS['reference'])}`" == "`false`"
