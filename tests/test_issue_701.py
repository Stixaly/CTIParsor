"""Tests for the read-only TAXII 2.1 conformance prototype, CLI, and study (#701)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from api.taxii_client import parse_taxii_collections, parse_taxii_discovery
from pipeline.taxii_readonly import (
    STIX_MEDIA_TYPE,
    TAXII_BASE_MEDIA_TYPE,
    TAXII_MEDIA_TYPE,
    TaxiiCollectionConfig,
    TaxiiConformanceResult,
    TaxiiDeploymentAssessment,
    TaxiiPrincipal,
    TaxiiQuotaPolicy,
    TaxiiReadOnlyServer,
    TaxiiResponse,
    TaxiiStoredObject,
    assess_taxii_deployment_option,
    build_conformance_server,
    hash_token,
    run_taxii_conformance_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "check_taxii_conformance.py"
ALPHA_HEADERS = {
    "Authorization": "Bearer reader-alpha",
    "Accept": TAXII_MEDIA_TYPE,
}
BETA_HEADERS = {
    "Authorization": "Bearer reader-beta",
    "Accept": TAXII_MEDIA_TYPE,
}


def test_dataclasses_validation_and_to_dict() -> None:
    quota = TaxiiQuotaPolicy(
        max_page_size=25,
        max_response_bytes=4096,
        max_requests_per_window=10,
        window_seconds=30.0,
    )
    assert quota.to_dict() == {
        "max_page_size": 25,
        "max_response_bytes": 4096,
        "max_requests_per_window": 10,
        "window_seconds": 30.0,
    }
    with pytest.raises(ValueError, match="max_page_size"):
        TaxiiQuotaPolicy(max_page_size=0)
    with pytest.raises(ValueError, match="window_seconds"):
        TaxiiQuotaPolicy(window_seconds=float("inf"))

    digest = hash_token("reader-alpha")
    principal = TaxiiPrincipal(
        principal_id="alpha",
        token_sha256=digest,
        allowed_collections=frozenset({"col-b", "col-a"}),
    )
    assert principal.to_dict() == {
        "principal_id": "alpha",
        "allowed_collections": ["col-a", "col-b"],
        "credential_digest_configured": True,
    }
    assert "reader-alpha" not in json.dumps(principal.to_dict())
    with pytest.raises(ValueError, match="token_sha256"):
        TaxiiPrincipal(principal_id="bad", token_sha256="not-a-digest")

    collection = TaxiiCollectionConfig(
        collection_id="col-public",
        title="Public",
        description="Public feed",
        media_types=(STIX_MEDIA_TYPE,),
    )
    assert collection.to_dict()["can_write"] is False
    assert collection.to_dict()["can_read"] is True
    with pytest.raises(ValueError, match="can_write=False"):
        TaxiiCollectionConfig(
            collection_id="col-rw",
            title="Writable",
            description="Must fail",
            can_write=True,
        )

    stored = TaxiiStoredObject(
        object_id="indicator--1",
        object_type="indicator",
        version="2026-12-01T00:00:00Z",
        date_added="2026-12-01T00:01:00Z",
        payload={"id": "indicator--1", "type": "indicator"},
        revoked=True,
        is_tombstone=True,
    )
    assert stored.to_dict()["is_tombstone"] is True

    resp = TaxiiResponse(
        status_code=200,
        headers={"Content-Type": TAXII_MEDIA_TYPE},
        body=b'{"title":"ok"}',
    )
    assert resp.to_dict()["body"] == {"title": "ok"}
    assert resp.to_dict()["body_bytes"] == len(resp.body)

    conf = TaxiiConformanceResult(
        case_id="c1",
        description="desc",
        passed=True,
        expected="exp",
        actual="act",
    )
    assert conf.to_dict()["passed"] is True

    assessment = TaxiiDeploymentAssessment(
        recommended_option="external_server_with_push_client",
        external_server_score=11,
        embedded_mvp_score=2,
        reasons=("reason 1",),
    )
    assert assessment.to_dict()["reasons"] == ["reason 1"]


def test_discovery_and_collections_interop_with_taxii_client() -> None:
    server = build_conformance_server()

    disc_resp = server.handle_request("GET", "/taxii2/", headers=BETA_HEADERS)
    assert disc_resp.status_code == 200
    assert disc_resp.headers["Content-Type"] == TAXII_MEDIA_TYPE
    parsed_disc = parse_taxii_discovery(disc_resp.body)
    assert parsed_disc.title
    assert parsed_disc.default is not None
    assert parsed_disc.default in parsed_disc.api_roots

    cols_resp = server.handle_request("GET", "/taxii2/api1/collections/", headers=BETA_HEADERS)
    assert cols_resp.status_code == 200
    assert cols_resp.headers["Content-Type"] == TAXII_MEDIA_TYPE
    parsed_cols = parse_taxii_collections(cols_resp.body)
    assert [c.id for c in parsed_cols] == ["col-public", "col-restricted"]
    assert all(c.can_read is True and c.can_write is False for c in parsed_cols)

    alpha_cols_resp = server.handle_request("GET", "/taxii2/api1/collections/", headers=ALPHA_HEADERS)
    alpha_cols = parse_taxii_collections(alpha_cols_resp.body)
    assert [c.id for c in alpha_cols] == ["col-public"]


def test_auth_and_authz_never_echo_credentials() -> None:
    server = build_conformance_server()

    missing = server.handle_request("GET", "/taxii2/", headers={"Accept": TAXII_MEDIA_TYPE})
    assert missing.status_code == 401
    assert missing.headers["WWW-Authenticate"] == "Bearer"
    assert missing.headers["Content-Type"] == TAXII_MEDIA_TYPE

    wrong_scheme = server.handle_request(
        "GET",
        "/taxii2/",
        headers={"Authorization": "Basic cmVhZGVyLWFscGhh", "Accept": TAXII_MEDIA_TYPE},
    )
    assert wrong_scheme.status_code == 401
    assert wrong_scheme.headers["WWW-Authenticate"] == "Bearer"

    bad_val = "wrong-pass"
    invalid = server.handle_request(
        "GET",
        "/taxii2/",
        headers={"Authorization": f"Bearer {bad_val}", "Accept": TAXII_MEDIA_TYPE},
    )
    assert invalid.status_code == 401
    assert invalid.headers["WWW-Authenticate"] == "Bearer"
    assert bad_val.encode("utf-8") not in invalid.body

    denied = server.handle_request("GET", "/taxii2/api1/collections/col-restricted/", headers=ALPHA_HEADERS)
    assert denied.status_code == 403
    assert b"reader-alpha" not in denied.body

    denied_objs = server.handle_request(
        "GET", "/taxii2/api1/collections/col-restricted/objects/", headers=ALPHA_HEADERS
    )
    assert denied_objs.status_code == 403


def test_unknown_routes_and_readonly_method_enforcement() -> None:
    server = build_conformance_server()

    assert server.handle_request("GET", "/taxii2/unknown/", headers=ALPHA_HEADERS).status_code == 404
    assert server.handle_request("GET", "/taxii2/api1/collections/missing/", headers=ALPHA_HEADERS).status_code == 404
    assert server.handle_request("GET", "/taxii2/api1/other/", headers=ALPHA_HEADERS).status_code == 404
    assert (
        server.handle_request("GET", "/taxii2/api1/collections/col-public/status/1/", headers=ALPHA_HEADERS).status_code
        == 404
    )
    assert server.handle_request("GET", "/taxii2", headers=ALPHA_HEADERS).status_code == 404

    for verb in ("POST", "PUT", "PATCH", "DELETE"):
        resp = server.handle_request(
            verb,
            "/taxii2/api1/collections/col-public/objects/",
            headers=ALPHA_HEADERS,
        )
        assert resp.status_code == 405
        assert resp.headers["Allow"] == "GET"
        assert resp.headers["Content-Type"] == TAXII_MEDIA_TYPE


@pytest.mark.parametrize(
    ("accept", "expected_status"),
    [
        ("*/*", 200),
        (TAXII_BASE_MEDIA_TYPE, 200),
        (TAXII_MEDIA_TYPE, 200),
        ("application/json, application/taxii+json;version=2.1;q=0.9", 200),
        ("application/json", 406),
        ("application/stix+json;version=2.1", 406),
        ("application/taxii+json;version=2.0", 406),
        ("application/taxii+json;version=2.1;q=0", 406),
    ],
)
def test_accept_header_negotiation(accept: str, expected_status: int) -> None:
    server = build_conformance_server()
    resp = server.handle_request(
        "GET",
        "/taxii2/",
        headers={"Authorization": "Bearer reader-alpha", "Accept": accept},
    )
    assert resp.status_code == expected_status
    assert resp.headers["Content-Type"] == TAXII_MEDIA_TYPE


def test_pagination_filtering_versions_and_tombstones() -> None:
    server = build_conformance_server()

    # Inline query string support + limit + opaque cursor + date-added headers
    p1 = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/?limit=2&match[version]=all",
        headers=ALPHA_HEADERS,
    )
    assert p1.status_code == 200
    body1 = p1.json_body()
    assert body1["more"] is True
    assert isinstance(body1["next"], str) and body1["next"]
    assert len(body1["objects"]) == 2
    assert p1.headers["X-TAXII-Date-Added-First"] == "2026-12-01T10:01:00.000Z"
    assert p1.headers["X-TAXII-Date-Added-Last"] == "2026-12-02T12:01:00.000Z"

    p2 = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"limit": "2", "match[version]": "all", "next": body1["next"]},
    )
    assert p2.status_code == 200
    body2 = p2.json_body()
    assert body2["more"] is False
    assert "next" not in body2
    assert len(body2["objects"]) == 2
    assert p2.headers["X-TAXII-Date-Added-First"] == "2026-12-03T08:01:00.000Z"
    assert p2.headers["X-TAXII-Date-Added-Last"] == "2026-12-04T09:01:00.000Z"

    # Reusing a cursor with different filters must fail closed with 400
    bad_cursor = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"limit": "2", "match[version]": "last", "next": body1["next"]},
    )
    assert bad_cursor.status_code == 400

    # Invalid limit / timestamp / cursor -> 400
    assert (
        server.handle_request(
            "GET",
            "/taxii2/api1/collections/col-public/objects/",
            headers=ALPHA_HEADERS,
            query={"limit": "0"},
        ).status_code
        == 400
    )
    assert (
        server.handle_request(
            "GET",
            "/taxii2/api1/collections/col-public/objects/",
            headers=ALPHA_HEADERS,
            query={"added_after": "2026-12-03T08:01:00"},
        ).status_code
        == 400
    )

    # Strict-greater added_after
    strict = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"added_after": "2026-12-03T08:01:00.000Z", "match[version]": "all"},
    )
    assert strict.status_code == 200
    assert [o["id"] for o in strict.json_body()["objects"]] == [
        "indicator--33333333-3333-4333-8333-333333333333"
    ]

    # Empty result omits X-TAXII-Date-Added-* headers
    empty = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"added_after": "2027-01-01T00:00:00Z"},
    )
    assert empty.status_code == 200
    assert empty.json_body() == {"more": False, "objects": []}
    assert "X-TAXII-Date-Added-First" not in empty.headers
    assert "X-TAXII-Date-Added-Last" not in empty.headers

    # match[id], match[type], match[version]
    ind_id = "indicator--11111111-1111-4111-8111-111111111111"
    for mode, expected_modified in (
        ("last", ["2026-12-02T12:00:00.000Z"]),
        ("first", ["2026-12-01T10:00:00.000Z"]),
        ("all", ["2026-12-01T10:00:00.000Z", "2026-12-02T12:00:00.000Z"]),
        ("2026-12-01T10:00:00Z", ["2026-12-01T10:00:00.000Z"]),
    ):
        ver_resp = server.handle_request(
            "GET",
            "/taxii2/api1/collections/col-public/objects/",
            headers=ALPHA_HEADERS,
            query={"match[id]": ind_id, "match[version]": mode},
        )
        assert ver_resp.status_code == 200
        assert [o["modified"] for o in ver_resp.json_body()["objects"]] == expected_modified

    malware_only = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"match[type]": "malware"},
    )
    assert [o["type"] for o in malware_only.json_body()["objects"]] == ["malware"]

    # Tombstone and revoked semantics in objects & manifest
    all_objs = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"match[version]": "all"},
    ).json_body()["objects"]
    assert sum(1 for o in all_objs if o.get("revoked") is True) == 2
    assert sum(1 for o in all_objs if o.get("x_ctiparsor_tombstone") is True) == 1

    manifest = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/manifest/",
        headers=ALPHA_HEADERS,
        query={"match[version]": "all"},
    )
    assert manifest.status_code == 200
    m_objs = manifest.json_body()["objects"]
    assert len(m_objs) == 4
    assert all(e["media_type"] == STIX_MEDIA_TYPE for e in m_objs)
    assert sum(1 for e in m_objs if e["revoked"] is True) == 2
    assert sum(1 for e in m_objs if e["x_ctiparsor_tombstone"] is True) == 1


def test_quotas_rate_limit_and_max_response_bytes() -> None:
    clock_now = [1000.0]
    rl_server = build_conformance_server(
        quota=TaxiiQuotaPolicy(max_requests_per_window=2, window_seconds=20.0),
        clock=lambda: clock_now[0],
    )
    assert rl_server.handle_request("GET", "/taxii2/", headers=ALPHA_HEADERS).status_code == 200
    assert rl_server.handle_request("GET", "/taxii2/", headers=ALPHA_HEADERS).status_code == 200
    limited = rl_server.handle_request("GET", "/taxii2/", headers=ALPHA_HEADERS)
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) >= 1

    # Different principal has its own quota bucket
    assert rl_server.handle_request("GET", "/taxii2/", headers=BETA_HEADERS).status_code == 200

    # Advancing past window frees the quota
    clock_now[0] += 21.0
    assert rl_server.handle_request("GET", "/taxii2/", headers=ALPHA_HEADERS).status_code == 200

    # Response byte cap shrinks page cleanly and returns 413 when indivisible
    shrink_server = build_conformance_server(
        quota=TaxiiQuotaPolicy(max_page_size=10, max_response_bytes=450),
    )
    shrunk = shrink_server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"match[version]": "all"},
    )
    assert shrunk.status_code == 200
    assert len(shrunk.body) <= 450
    assert shrunk.json_body()["more"] is True

    # Follow cursor to confirm complete traversal under byte cap
    page2 = shrink_server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"match[version]": "all", "next": shrunk.json_body()["next"]},
    )
    assert page2.status_code == 200
    assert len(page2.body) <= 450

    tiny_server = build_conformance_server(
        quota=TaxiiQuotaPolicy(max_page_size=10, max_response_bytes=120),
    )
    too_large = tiny_server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=ALPHA_HEADERS,
        query={"match[version]": "all"},
    )
    assert too_large.status_code == 413

    # Empty collection check with custom minimal server
    empty_server = TaxiiReadOnlyServer(
        collections=(TaxiiCollectionConfig("empty", "Empty", "Empty collection"),),
        principals=(TaxiiPrincipal("reader", hash_token("reader-alpha"), frozenset({"empty"})),),
    )
    res = empty_server.handle_request("GET", "/taxii2/api1/collections/empty/objects/", headers=ALPHA_HEADERS)
    assert res.status_code == 200
    assert res.json_body() == {"more": False, "objects": []}


def test_conformance_suite_and_deployment_assessment() -> None:
    results = run_taxii_conformance_suite()
    assert len(results) >= 18
    assert all(r.passed for r in results), [r.to_dict() for r in results if not r.passed]

    default_assessment = assess_taxii_deployment_option()
    assert default_assessment.recommended_option == "external_server_with_push_client"
    assert default_assessment.external_server_score > default_assessment.embedded_mvp_score
    assert len(default_assessment.reasons) >= 5

    embedded_favored = assess_taxii_deployment_option(
        existing_push_client=False,
        has_external_taxii_server=False,
        single_maintainer=False,
        require_persistent_version_history=False,
        require_multi_tenant_feeds=False,
        require_external_subscribers=False,
        require_inbound_write_api=False,
    )
    assert embedded_favored.recommended_option == "embedded_readonly_mvp"
    assert embedded_favored.embedded_mvp_score > embedded_favored.external_server_score


def test_cli_conformance_checker(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    out_json = tmp_path / "conformance.json"
    out_md = tmp_path / "conformance.md"
    run_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--json",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_proc.returncode == 0, run_proc.stderr
    payload = json.loads(run_proc.stdout)
    assert payload["all_passed"] is True
    assert payload["failed"] == 0
    assert payload["passed"] == payload["total"]
    assert payload["assessment"]["recommended_option"] == "external_server_with_push_client"

    case_ids = {r["case_id"] for r in payload["results"]}
    assert "interop-parse-discovery" in case_ids
    assert "interop-parse-collections" in case_ids

    assert out_json.exists()
    assert json.loads(out_json.read_text(encoding="utf-8")) == payload
    md_text = out_md.read_text(encoding="utf-8")
    assert md_text.startswith("# TAXII 2.1 read-only conformance report (#701)")
    assert "PASS" in md_text
