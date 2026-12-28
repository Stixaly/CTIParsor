# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #1143 offline CVSS/OpenCTI, KEV, and EPSS evaluation harness."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.vuln_cvss_kev_epss_eval import (
    DEFAULT_AS_OF_DATE,
    FEED_CIRCL_NVD,
    FEED_CISA_KEV,
    FEED_FIRST_EPSS,
    ID_KIND_CVE,
    ID_KIND_GHSA,
    ID_KIND_INVALID,
    ORIGIN_EXTERNAL_ENRICHMENT,
    STATUS_ABSENT_FROM_EPSS,
    STATUS_ABSENT_FROM_KEV,
    STATUS_EXCLUDED_NON_CVE,
    STATUS_INVALID_ID,
    STATUS_MATCHED,
    STATUS_SCORE_ZERO,
    STATUS_SOURCE_NOT_LOADED,
    STATUS_STALE_SNAPSHOT,
    classify_vulnerability_id,
    cvss_v3_severity,
    evaluate_vuln_cvss_kev_epss,
    inspect_stage4_vulnerability_surface,
    load_epss_snapshot,
    load_kev_snapshot,
    render_markdown_report,
    validate_stix_vulnerability_bundle,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "eval_vuln_cvss_kev_epss.py"


def _by_case(report):
    """Index evaluation results by case_id."""
    return {r.case_id: r for r in report.results}


def test_default_synthetic_suite_invariants():
    report = evaluate_vuln_cvss_kev_epss(repo_root=REPO_ROOT)
    assert report.network_calls_executed == 0
    assert report.real_llm_executed is False
    assert report.bundle_errors == ()
    m = report.metrics
    assert m.total_scenarios == 6
    assert m.total_vulnerabilities == 8
    assert m.cve_count == 6
    assert m.ghsa_excluded_count == 1
    assert m.invalid_id_count == 1
    assert m.cvss_score_zero_count == 1
    assert m.epss_score_zero_count == 1
    assert m.kev_source_not_loaded_count == 1
    assert m.epss_source_not_loaded_count == 1
    assert m.kev_stale_count == 1
    assert m.epss_stale_count == 1
    assert m.legacy_compat_ok_count == m.total_vulnerabilities
    assert m.provenance_ok_count == m.total_vulnerabilities
    assert m.bundle_error_count == 0
    assert m.fabricated_cve_count == 0
    assert m.null_custom_prop_count == 0
    assert m.mismatch_count == 0


def test_stage4_read_only_ast_surface():
    surface = inspect_stage4_vulnerability_surface(REPO_ROOT)
    assert surface.inspected is True
    assert surface.emits_x_cvss_v3_score is True
    assert surface.emits_x_cvss_v3_vector is True
    assert surface.emits_x_opencti_cvss_base_score is False
    assert surface.emits_x_opencti_cvss_base_severity is False
    assert surface.emits_x_opencti_cvss_vector_string is False
    assert surface.emits_kev_properties is False
    assert surface.emits_epss_properties is False


def test_deterministic_output_across_runs():
    r1 = evaluate_vuln_cvss_kev_epss(seed=1143, as_of_date=DEFAULT_AS_OF_DATE, repo_root=REPO_ROOT)
    r2 = evaluate_vuln_cvss_kev_epss(seed=1143, as_of_date=DEFAULT_AS_OF_DATE, repo_root=REPO_ROOT)
    assert json.dumps(r1.to_dict(), sort_keys=True) == json.dumps(r2.to_dict(), sort_keys=True)


def test_tri_state_kev_and_epss_distinctions():
    report = evaluate_vuln_cvss_kev_epss(repo_root=REPO_ROOT)
    cases = _by_case(report)

    full = cases["scn-01-full-match"]
    assert full.kev_status == STATUS_MATCHED
    assert full.kev_in_catalog is True
    assert full.epss_status == STATUS_MATCHED
    assert full.epss_score == pytest.approx(0.9421)
    assert full.stix_object is not None
    assert full.stix_object["x_cvss_v3_score"] == 9.8
    assert full.stix_object["x_opencti_cvss_base_score"] == 9.8
    assert full.stix_object["x_opencti_cvss_base_severity"] == "CRITICAL"
    assert full.stix_object["x_opencti_cvss_vector_string"] == full.stix_object["x_cvss_v3_vector"]

    absent = cases["scn-02-absent-kev-with-epss"]
    assert absent.kev_status == STATUS_ABSENT_FROM_KEV
    assert absent.kev_in_catalog is False
    assert absent.epss_status == STATUS_MATCHED

    absent_both = cases["scn-02b-absent-both"]
    assert absent_both.kev_status == STATUS_ABSENT_FROM_KEV
    assert absent_both.kev_in_catalog is False
    assert absent_both.epss_status == STATUS_ABSENT_FROM_EPSS
    assert absent_both.stix_object is not None
    assert "x_cvss_v3_vector" not in absent_both.stix_object
    assert "x_opencti_cvss_vector_string" not in absent_both.stix_object

    zero = cases["scn-03-score-zero"]
    assert zero.cvss_score == 0.0
    assert zero.cvss_severity == "NONE"
    assert zero.cvss_status == STATUS_SCORE_ZERO
    assert zero.epss_score == 0.0
    assert zero.epss_status == STATUS_SCORE_ZERO
    assert zero.stix_object is not None
    assert zero.stix_object["x_cvss_v3_score"] == 0.0
    assert zero.stix_object["x_opencti_cvss_base_score"] == 0.0
    assert zero.stix_object["x_ctiparsor_epss_score"] == 0.0

    offline = cases["scn-04-offline-unloaded"]
    assert offline.kev_status == STATUS_SOURCE_NOT_LOADED
    assert offline.kev_in_catalog is None
    assert offline.epss_status == STATUS_SOURCE_NOT_LOADED
    assert offline.stix_object is not None
    assert "x_opencti_cisa_kev" not in offline.stix_object
    assert "x_ctiparsor_epss_score" not in offline.stix_object

    stale = cases["scn-05-stale-snapshots"]
    assert stale.kev_status == STATUS_STALE_SNAPSHOT
    assert stale.kev_stale is True
    assert stale.kev_in_catalog is True
    assert stale.epss_status == STATUS_STALE_SNAPSHOT
    assert stale.epss_stale is True
    assert any("stale" in w for w in stale.warnings)


def test_provenance_separation_tags_every_enriched_field():
    report = evaluate_vuln_cvss_kev_epss(repo_root=REPO_ROOT)
    full = _by_case(report)["scn-01-full-match"]
    assert full.stix_object is not None
    prov = full.stix_object["x_ctiparsor_enrichment_provenance"]
    assert prov["x_opencti_cvss_base_score"]["origin"] == ORIGIN_EXTERNAL_ENRICHMENT
    assert prov["x_opencti_cvss_base_score"]["source"] == FEED_CIRCL_NVD
    assert prov["x_opencti_cisa_kev"]["origin"] == ORIGIN_EXTERNAL_ENRICHMENT
    assert prov["x_opencti_cisa_kev"]["source"] == FEED_CISA_KEV
    assert prov["x_ctiparsor_epss_score"]["origin"] == ORIGIN_EXTERNAL_ENRICHMENT
    assert prov["x_ctiparsor_epss_score"]["source"] == FEED_FIRST_EPSS
    for field in full.enriched_fields:
        assert field.origin == ORIGIN_EXTERNAL_ENRICHMENT
        assert field.snapshot_date is not None


def test_ghsa_only_boundary_and_invalid_ids():
    assert classify_vulnerability_id("CVE-2024-3094", max_year=2027) == ID_KIND_CVE
    assert classify_vulnerability_id("GHSA-2222-3333-4444", max_year=2027) == ID_KIND_GHSA
    assert classify_vulnerability_id("CVE-0000-1234", max_year=2027) == ID_KIND_INVALID
    assert classify_vulnerability_id("not-a-vuln", max_year=2027) == ID_KIND_INVALID

    report = evaluate_vuln_cvss_kev_epss(repo_root=REPO_ROOT)
    cases = _by_case(report)
    ghsa = cases["scn-06-ghsa-only"]
    assert ghsa.id_kind == ID_KIND_GHSA
    assert ghsa.kev_status == STATUS_EXCLUDED_NON_CVE
    assert ghsa.epss_status == STATUS_EXCLUDED_NON_CVE
    assert ghsa.kev_in_catalog is None
    assert ghsa.stix_object is not None
    assert all(ref["source_name"] != "cve" for ref in ghsa.stix_object["external_references"])

    invalid = cases["scn-06b-invalid-cve"]
    assert invalid.id_kind == ID_KIND_INVALID
    assert invalid.kev_status == STATUS_INVALID_ID
    assert invalid.epss_status == STATUS_INVALID_ID
    assert invalid.stix_object is None


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (None, None),
        (True, None),
        (-0.1, None),
        (10.1, None),
        (float("nan"), None),
        (0.0, "NONE"),
        (3.9, "LOW"),
        (4.0, "MEDIUM"),
        (6.9, "MEDIUM"),
        (7.0, "HIGH"),
        (8.9, "HIGH"),
        (9.0, "CRITICAL"),
        (10.0, "CRITICAL"),
    ],
)
def test_cvss_v3_severity_boundaries(score, expected):
    assert cvss_v3_severity(score) == expected


def test_load_kev_and_epss_files_and_malformed_inputs(tmp_path: Path):
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(
        json.dumps(
            {
                "dateReleased": "2026-12-20",
                "vulnerabilities": [
                    {"cveID": "CVE-2024-7777", "dateAdded": "2024-07-01"},
                    {"cveID": "GHSA-2222-3333-4444"},
                ],
            }
        ),
        encoding="utf-8",
    )
    kev = load_kev_snapshot(kev_path)
    assert kev.loaded is True
    assert kev.snapshot_date == "2026-12-20"
    assert "CVE-2024-7777" in kev.entries
    assert len(kev.warnings) == 1

    epss_csv = tmp_path / "epss.csv"
    epss_csv.write_text(
        "#model_version:v2023.03.01,score_date:2026-12-20\n"
        "cve,epss,percentile\n"
        "CVE-2024-7777,0.0,0.0\n"
        "CVE-2024-8888,0.42,0.91\n",
        encoding="utf-8",
    )
    epss = load_epss_snapshot(epss_csv)
    assert epss.loaded is True
    assert epss.snapshot_date == "2026-12-20"
    assert epss.entries["CVE-2024-7777"].score == 0.0
    assert epss.entries["CVE-2024-8888"].score == pytest.approx(0.42)

    input_path = tmp_path / "input.json"
    input_path.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {"case_id": "ext-1", "identifier": "CVE-2024-7777", "cvss_score": 6.5},
                ]
            }
        ),
        encoding="utf-8",
    )
    report = evaluate_vuln_cvss_kev_epss(
        input_path,
        kev_file=kev_path,
        epss_file=epss_csv,
        as_of_date="2026-12-28",
        repo_root=REPO_ROOT,
    )
    ext = _by_case(report)["ext-1"]
    assert ext.kev_in_catalog is True
    assert ext.epss_status == STATUS_SCORE_ZERO
    assert ext.epss_score == 0.0

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="malformed KEV JSON"):
        load_kev_snapshot(bad_json)

    bad_epss = tmp_path / "bad_epss.csv"
    bad_epss.write_text("cve,epss\nCVE-2024-1234,1.5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="within \\[0.0, 1.0\\]"):
        load_epss_snapshot(bad_epss)


def test_bundle_validator_catches_fabricated_cve_and_null_props():
    bad_bundle = {
        "type": "bundle",
        "id": "bundle--11111111-1111-1111-1111-111111111111",
        "objects": [
            {
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": "vulnerability--22222222-2222-2222-2222-222222222222",
                "created": "2026-12-28T00:00:00.000Z",
                "modified": "2026-12-28T00:00:00.000Z",
                "name": "GHSA-2222-3333-4444",
                "external_references": [{"source_name": "cve", "external_id": "CVE-2024-0001"}],
                "x_cvss_v3_vector": None,
            }
        ],
    }
    errors = validate_stix_vulnerability_bundle(bad_bundle)
    assert any("GHSA advisory" in e for e in errors)
    assert any("must not be null" in e for e in errors)


def test_cli_outputs_and_exit_code_2_on_invalid_input(tmp_path: Path):
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["metrics"]["mismatch_count"] == 0
    assert json_out.exists()
    assert md_out.exists()
    assert md_out.read_text(encoding="utf-8") == render_markdown_report(
        evaluate_vuln_cvss_kev_epss(repo_root=REPO_ROOT)
    )

    bad = subprocess.run(
        [sys.executable, str(CLI_PATH), "--kev-file", str(tmp_path / "missing.json")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert bad.returncode == 2
    assert "error:" in bad.stderr
