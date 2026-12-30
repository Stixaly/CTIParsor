# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #938 offline Sigma synthesis evaluation harness."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.sigma_synthesis_eval import (
    OPTION_RETIRE,
    OPTION_WIRE,
    REVIEW_ACCEPTED,
    REVIEW_PENDING,
    TARGET_MODULE,
    TARGET_SYMBOL,
    TRIGGER_AUTOMATIC,
    TRIGGER_EXPLICIT,
    DraftScenario,
    audit_call_sites,
    build_synthetic_scenarios,
    evaluate_options,
    evaluate_sigma_synthesis,
    parse_sigma_yaml,
    render_markdown_report,
    validate_sigma_draft,
)
from pipeline.detection.observables import Observable
from pipeline.detection.synth_sigma import synthesize_sigma

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "eval_sigma_synthesis.py"


def _by_id(report):
    """Index draft validation results by scenario_id."""
    return {item.scenario_id: item for item in report.results}


def _valid_yaml(*, rule_id: str = "11111111-2222-5333-8444-555555555599", status: str = "experimental") -> str:
    """Return a minimal valid experimental Sigma YAML document."""
    return (
        "title: 'Draft — DNS check (unit-test)'\n"
        f"id: {rule_id}\n"
        f"status: {status}\n"
        "description: |\n"
        "    Draft only — not validated on live telemetry.\n"
        "references:\n"
        "    - 'report:unit-938'\n"
        "author: 'CTIParsor (analyst opt-in, report unit-938)'\n"
        "date: 2026-12-29\n"
        "logsource:\n"
        "    category: dns_query\n"
        "detection:\n"
        "    selection:\n"
        "        QueryName:\n"
        "            - 'unit.example.invalid'\n"
        "    condition: selection\n"
        "falsepositives:\n"
        "    - Unknown\n"
        "level: medium\n"
    )


def test_real_repo_audit_finds_zero_production_callers():
    audit = audit_call_sites(REPO_ROOT)
    assert audit.target_module == TARGET_MODULE
    assert audit.target_symbol == TARGET_SYMBOL
    assert audit.target_module_exists is True
    assert audit.target_module_lines > 0
    assert audit.definition_lineno is not None
    assert audit.has_production_caller is False
    assert audit.production_callers == ()
    assert audit.production_imports == ()
    assert audit.total_test_file_lines > 0
    assert len(audit.test_findings) > 0


def test_audit_detects_production_caller_in_temp_tree(tmp_path: Path):
    target_dir = tmp_path / "pipeline" / "detection"
    target_dir.mkdir(parents=True)
    (target_dir / "synth_sigma.py").write_text(
        "def synthesize_sigma(obs):\n    return []\n",
        encoding="utf-8",
    )
    api_dir = tmp_path / "api"
    api_dir.mkdir(parents=True)
    (api_dir / "route.py").write_text(
        "from pipeline.detection.synth_sigma import synthesize_sigma\n"
        "def run():\n    return synthesize_sigma([])\n",
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_route.py").write_text(
        "from pipeline.detection.synth_sigma import synthesize_sigma\n"
        "def test_it():\n    assert synthesize_sigma([]) == []\n",
        encoding="utf-8",
    )

    audit = audit_call_sites(tmp_path)
    assert audit.has_production_caller is True
    assert len(audit.production_imports) == 1
    assert len(audit.production_callers) == 1
    assert audit.production_callers[0].path == "api/route.py"
    assert len(audit.test_findings) == 2


def test_audit_raises_value_error_for_missing_root(tmp_path: Path):
    with pytest.raises(ValueError, match="does not exist"):
        audit_call_sites(tmp_path / "does_not_exist")


def test_parser_accepts_real_synth_sigma_output():
    obs = [
        Observable("domain", "alpha.example.com", "test", "alpha.example.com"),
        Observable("ip", "198.51.100.77", "test", "198.51.100.77"),
    ]
    drafts = synthesize_sigma(
        obs,
        job_id="job-938-parity",
        report_title="Synthetic Report 938",
        techniques=("T1071.004",),
        platform="linux",
        date="2026-12-29",
    )
    assert len(drafts) == 2
    for draft in drafts:
        parsed, errors = parse_sigma_yaml(draft.yaml_text)
        assert errors == ()
        assert parsed is not None
        assert parsed["status"] == "experimental"
        scenario = DraftScenario(
            scenario_id=f"parity_{draft.kind}",
            title=draft.title,
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_ACCEPTED,
            included_in_bundle=True,
            report_ref="report:job-938-parity",
            author="CTIParsor (generated from report job-938-parity)",
            linked_ttp_ids=draft.techniques,
            linked_observables=draft.sources,
            yaml_text=draft.yaml_text,
            expected_valid=True,
            expected_opencti_safe=True,
            expected_bundle_eligible=True,
            expected_violations=(),
        )
        res = validate_sigma_draft(scenario)
        assert res.valid is True
        assert res.opencti_import_safe is True
        assert res.bundle_eligible is True


def test_synthetic_suite_all_expectations_match_and_order_invariant():
    report = evaluate_sigma_synthesis(root=REPO_ROOT, seed=938)
    assert report.source_mode == "synthetic"
    assert report.real_llm_executed is False
    assert report.real_env_connected is False
    assert report.metrics.total_scenarios == 10
    assert report.metrics.expectations_matched == 10
    assert report.metrics.expectation_accuracy == 1.0
    assert report.metrics.false_accepts == 0
    assert report.metrics.false_rejects == 0
    assert report.metrics.order_invariant is True

    by_id = _by_id(report)
    assert by_id["valid_ttp_linked_accepted"].bundle_eligible is True
    assert by_id["valid_observable_linked_accepted"].bundle_eligible is True
    assert by_id["accepted_draft_included_with_provenance"].bundle_eligible is True
    assert "automatic_trigger_forbidden" in by_id["automatic_trigger_violation"].violations
    assert "missing_status_experimental" in by_id["missing_status_experimental"].violations
    assert "invalid_detection_condition" in by_id["broken_detection_condition"].violations
    assert by_id["broken_detection_condition"].opencti_import_safe is False
    assert "yaml_parse_error" in by_id["malformed_yaml_control_char"].violations
    assert by_id["unaccepted_draft_excluded"].valid is True
    assert by_id["unaccepted_draft_excluded"].bundle_eligible is False
    assert "unaccepted_draft_in_bundle" in by_id["unaccepted_draft_leaked_into_bundle"].violations
    assert (
        "telemetry_claim_without_evidence"
        in by_id["telemetry_untested_false_claim"].violations
    )


def test_validation_rejects_non_experimental_status_and_missing_provenance():
    sc = DraftScenario(
        scenario_id="stable_no_prov",
        title="Stable status without provenance",
        trigger_mode=TRIGGER_AUTOMATIC,
        review_status=REVIEW_PENDING,
        included_in_bundle=True,
        report_ref="",
        author="",
        linked_ttp_ids=(),
        linked_observables=(),
        yaml_text=_valid_yaml(status="stable"),
        expected_valid=False,
        expected_opencti_safe=True,
        expected_bundle_eligible=False,
    )
    res = validate_sigma_draft(sc)
    assert res.valid is False
    assert "missing_status_experimental" in res.violations
    assert "automatic_trigger_forbidden" in res.violations
    assert "missing_provenance:report_ref" in res.violations
    assert "missing_linkage" in res.violations
    assert "unaccepted_draft_in_bundle" in res.violations


def test_rubric_exposes_both_options_and_scores_transparently():
    report = evaluate_sigma_synthesis(root=REPO_ROOT, seed=938)
    rubric = report.rubric
    option_ids = {opt.option_id for opt in rubric.options}
    assert option_ids == {OPTION_WIRE, OPTION_RETIRE}
    assert rubric.decision_support_only is True
    assert rubric.recommended_option == OPTION_RETIRE
    for opt in rubric.options:
        assert abs(sum(c.weight for c in opt.criteria) - 1.0) < 1e-9
        assert 1.0 <= opt.weighted_score <= 5.0

    # Confirm rubric switches when production caller exists.
    recomputed = evaluate_options(report.audit, report.metrics)
    assert recomputed.recommended_option == OPTION_RETIRE


def test_cli_json_markdown_and_outputs(tmp_path: Path):
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--root",
            str(REPO_ROOT),
            "--seed",
            "938",
            "--json",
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
    assert payload["issue"] == 938
    assert payload["metrics"]["expectation_accuracy"] == 1.0
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload
    assert md_out.read_text(encoding="utf-8").startswith("# Offline Sigma Synthesis Evaluation")

    rendered = render_markdown_report(evaluate_sigma_synthesis(root=REPO_ROOT, seed=938))
    assert "Option A" in rendered and "Option B" in rendered


def test_cli_external_input_and_invalid_input_exit_2(tmp_path: Path):
    custom = tmp_path / "custom.json"
    first = build_synthetic_scenarios()[0].to_dict()
    custom.write_text(json.dumps({"scenarios": [first]}), encoding="utf-8")

    ok = subprocess.run(
        [sys.executable, str(CLI_PATH), "--root", str(REPO_ROOT), "--input", str(custom), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["source_mode"] == "external"

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    err = subprocess.run(
        [sys.executable, str(CLI_PATH), "--root", str(REPO_ROOT), "--input", str(bad)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert err.returncode == 2
    assert "error:" in err.stderr
