# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the standalone offline GHSA advisory evaluation harness (#1401)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.ghsa_advisory_eval import (
    DEFAULT_SEED,
    LINK_AMBIGUOUS_ADJACENT,
    LINK_CONTRADICTORY,
    LINK_EXPLICIT,
    SECTION_BIBLIOGRAPHY,
    SECTION_BODY,
    analyze_advisory_links,
    build_stix_vulnerability_candidates,
    build_synthetic_scenarios,
    deterministic_vulnerability_stix_id,
    evaluate_ghsa_advisories,
    extract_advisory_mentions,
    gate_cve_enrichment,
    is_valid_ghsa_id,
    load_ghsa_eval_input,
    parse_github_advisory_url,
    render_markdown_report,
)
from pipeline.stix_ids import named_object_id

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_ghsa_advisories.py"


def test_ghsa_id_strict_syntax_validation() -> None:
    """Valid base-20 GHSA IDs pass; truncated, invalid-alphabet, and extra groups fail."""
    assert is_valid_ghsa_id("GHSA-2345-6789-cfgh")
    assert is_valid_ghsa_id("ghsa-w3pj-wh35-fq8w")
    assert is_valid_ghsa_id("  GHSA-CFGH-JMPQ-RVWX  ")

    for bad in (
        "",
        "GHSA-2345-6789-cfg",
        "GHSA-2345-6789",
        "GHSA-234-6789-cfgh",
        "GHSA-0000-1111-abcd",
        "GHSA-aaaa-bbbb-cccc",
        "GHSA-2345-6789-cfgh-jmpr",
        "GHSA-2345-6789-cfghx",
        "XGHSA-2345-6789-cfgh",
        "CVE-2024-50001",
    ):
        assert not is_valid_ghsa_id(bad), f"expected rejection for {bad!r}"


def test_url_parsing_exact_hostname_and_defanging() -> None:
    """Exact hostname matching accepts GitHub advisory URLs and rejects lookalikes."""
    repo_url = "https://github.com/example-org/example-lib/security/advisories/ghsa-4567-89cf-ghjm"
    parsed_repo = parse_github_advisory_url(repo_url)
    assert parsed_repo is not None
    assert parsed_repo.ghsa_id == "GHSA-4567-89CF-GHJM"
    assert parsed_repo.hostname == "github.com"
    assert not parsed_repo.defanged

    advisory_endpoint = "https://api.github.com/repos/example-org/example-lib/security-advisories/GHSA-5678-9cfg-hjmp"
    parsed_endpoint = parse_github_advisory_url(advisory_endpoint)
    assert parsed_endpoint is not None
    assert parsed_endpoint.hostname == "api.github.com"
    assert parsed_endpoint.ghsa_id == "GHSA-5678-9CFG-HJMP"

    defanged = "hxxps://github[.]com/example-org/widget/security/advisories/GHSA-789c-fghj-mpqr"
    parsed_defanged = parse_github_advisory_url(defanged)
    assert parsed_defanged is not None
    assert parsed_defanged.defanged is True
    assert parsed_defanged.original_url == defanged
    assert parsed_defanged.canonical_url == (
        "https://github.com/example-org/widget/security/advisories/GHSA-789C-FGHJ-MPQR"
    )

    for spoofed in (
        "https://github.com.evil.example/advisories/GHSA-89cf-ghjm-pqrv",
        "https://evil.example/github.com/advisories/GHSA-9cfg-hjm2-qrvx",
        "https://notgithub.com/advisories/GHSA-cfg2-hjmp-qrv3",
        "ftp://github.com/advisories/GHSA-cfg2-hjmp-qrv3",
        "https://github.com/example-org/example-lib/issues/GHSA-cfg2-hjmp-qrv3",
        "https://github.com/advisories/GHSA-2345-6789-cfg",
    ):
        assert parse_github_advisory_url(spoofed) is None, f"expected rejection for {spoofed!r}"


def test_stix_id_matches_pipeline_stix_ids() -> None:
    """Offline deterministic vulnerability ID matches pipeline.stix_ids.named_object_id."""
    for name in ("GHSA-2345-6789-CFGH", "ghsa-2345-6789-cfgh ", "CVE-2024-50001"):
        assert deterministic_vulnerability_stix_id(name) == named_object_id("vulnerability", name)


def test_full_synthetic_suite_metrics_and_invariants() -> None:
    """All 13 synthetic scenarios pass every accuracy, boundary, and determinism invariant."""
    scenarios = build_synthetic_scenarios()
    assert len(scenarios) == 13

    report = evaluate_ghsa_advisories(scenarios, seed=DEFAULT_SEED)
    metrics = report.metrics

    assert report.network_calls_made == 0
    assert report.real_llm_executed is False
    assert report.order_stability_ok is True
    assert metrics.all_invariants_ok is True

    assert metrics.identifier_precision == 1.0
    assert metrics.identifier_recall == 1.0
    assert metrics.identifier_f1 == 1.0
    assert metrics.ghsa_precision == 1.0
    assert metrics.ghsa_recall == 1.0
    assert metrics.ghsa_f1 == 1.0
    assert metrics.cve_precision == 1.0
    assert metrics.cve_recall == 1.0
    assert metrics.cve_f1 == 1.0

    # Strict zero-fabrication and #1143 enrichment boundary guarantees.
    assert metrics.fabricated_cve_count == 0
    assert metrics.fabricated_nvd_link_count == 0
    assert metrics.ghsa_sent_to_cve_enrichment_count == 0
    assert metrics.improper_cve_ghsa_merge_count == 0
    assert metrics.false_positive_invalid_tokens == 0
    assert metrics.url_host_validation_rejections == 3

    # Baseline gain and preservation.
    assert metrics.cve_baseline_preservation_rate == 1.0
    assert metrics.identifier_recall > metrics.baseline_identifier_recall
    assert metrics.duplicate_mentions >= 2
    assert metrics.duplicate_rate > 0.0

    # Link, section, and second-export stability checks.
    assert metrics.explicit_link_accuracy == 1.0
    assert metrics.ambiguous_kept_separate == metrics.ambiguous_expected > 0
    assert metrics.contradictory_flagged_for_review == metrics.contradictory_expected > 0
    assert metrics.bibliography_only_separated == metrics.bibliography_only_expected > 0
    assert metrics.stix_id_stability_rate == 1.0

    # Serialization sanity.
    serialized = json.loads(json.dumps(report.to_dict()))
    assert serialized["schema_version"] == report.schema_version
    assert "GHSA Advisory Evaluation Report (#1401)" in render_markdown_report(report)


def test_prose_only_ghsa_has_no_fabricated_url_or_cve() -> None:
    """A prose-only GHSA retains its original form and span without fabricating a URL or CVE."""
    text = "Exploited ghsa-2345-6789-cfgh before patching."
    mentions, parsed_urls, rejected_urls = extract_advisory_mentions(text)
    assert not parsed_urls
    assert not rejected_urls
    assert len(mentions) == 1
    mention = mentions[0]
    assert mention.canonical_id == "GHSA-2345-6789-CFGH"
    assert mention.written_form == "ghsa-2345-6789-cfgh"
    assert text[mention.span_start:mention.span_end] == "ghsa-2345-6789-cfgh"
    assert mention.advisory_url is None
    assert mention.section_role == SECTION_BODY

    decisions = gate_cve_enrichment(mentions)
    assert len(decisions) == 1
    assert decisions[0].send_to_cve_enrichment is False

    candidates = build_stix_vulnerability_candidates(mentions, analyze_advisory_links(text, mentions))
    assert len(candidates) == 1
    assert candidates[0].external_references == (
        {"source_name": "ghsa", "external_id": "GHSA-2345-6789-CFGH"},
    )


def test_linking_explicit_ambiguous_negated_and_contradictory() -> None:
    """Explicit bindings link; adjacent, negated, and contradictory pairs never merge."""
    explicit_text = "Advisory GHSA-2345-6789-cfgh is tracked as CVE-2024-51001."
    exp_mentions, _, _ = extract_advisory_mentions(explicit_text)
    exp_links = analyze_advisory_links(explicit_text, exp_mentions)
    assert [(lnk.ghsa_id, lnk.cve_id, lnk.status) for lnk in exp_links] == [
        ("GHSA-2345-6789-CFGH", "CVE-2024-51001", LINK_EXPLICIT)
    ]

    neg_text = "GHSA-2345-6789-cfgh is unrelated to CVE-2024-51002."
    neg_mentions, _, _ = extract_advisory_mentions(neg_text)
    neg_links = analyze_advisory_links(neg_text, neg_mentions)
    assert len(neg_links) == 1
    assert neg_links[0].status == LINK_CONTRADICTORY
    assert neg_links[0].needs_review is True

    adj_text = "We fixed GHSA-2345-6789-cfgh, and separately mitigated CVE-2024-51003."
    adj_mentions, _, _ = extract_advisory_mentions(adj_text)
    adj_links = analyze_advisory_links(adj_text, adj_mentions)
    assert len(adj_links) == 1
    assert adj_links[0].status == LINK_AMBIGUOUS_ADJACENT
    adj_cands = build_stix_vulnerability_candidates(adj_mentions, adj_links)
    assert {c.name for c in adj_cands} == {"GHSA-2345-6789-CFGH", "CVE-2024-51003"}


def test_bibliography_vs_body_section_role() -> None:
    """A GHSA cited in both body and bibliography promotes to report vulnerability."""
    text = (
        "## Summary\n"
        "The gateway was hit via GHSA-2345-6789-cfgh.\n\n"
        "## References\n"
        "[1] https://github.com/advisories/GHSA-2345-6789-cfgh\n"
        "[2] https://github.com/advisories/GHSA-3456-789c-fghj\n"
    )
    mentions, _, _ = extract_advisory_mentions(text)
    roles_by_id: dict[str, set[str]] = {}
    for m in mentions:
        roles_by_id.setdefault(m.canonical_id, set()).add(m.section_role)
    assert roles_by_id["GHSA-2345-6789-CFGH"] == {SECTION_BODY, SECTION_BIBLIOGRAPHY}
    assert roles_by_id["GHSA-3456-789C-FGHJ"] == {SECTION_BIBLIOGRAPHY}

    cands = {c.name: c for c in build_stix_vulnerability_candidates(mentions, [])}
    assert cands["GHSA-2345-6789-CFGH"].emitted_as_report_vulnerability is True
    assert cands["GHSA-3456-789C-FGHJ"].emitted_as_report_vulnerability is False


def test_load_input_validation_errors(tmp_path: Path) -> None:
    """Invalid JSON replay inputs raise ValueError cleanly."""
    missing = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="does not exist"):
        load_ghsa_eval_input(missing)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_ghsa_eval_input(bad_json)

    empty_scenarios = tmp_path / "empty.json"
    empty_scenarios.write_text(json.dumps({"scenarios": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty list"):
        load_ghsa_eval_input(empty_scenarios)


def test_cli_json_outputs_and_invalid_input_exit_2(tmp_path: Path) -> None:
    """CLI writes JSON/Markdown outputs (exit 0) and exits 2 on invalid input."""
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--json",
            "--seed",
            "1401",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["metrics"]["all_invariants_ok"] is True
    assert payload["network_calls_made"] == 0
    assert json_out.exists()
    assert md_out.exists()

    bad_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(tmp_path / "nonexistent.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
    assert "error:" in bad_proc.stderr
