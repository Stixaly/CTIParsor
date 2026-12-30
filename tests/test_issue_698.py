# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for the offline Indicator validity vs. revocation harness (#698)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.indicator_validity_revocation_eval import (
    TLP_MARKINGS,
    IndicatorCase,
    ValidityPolicyConfig,
    build_synthetic_cases,
    default_policy_configs,
    evaluate_case,
    evaluate_indicator_validity_revocation,
    format_utc_ms,
    parse_utc_timestamp,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_MODULE_PATH = REPO_ROOT / "evaluation" / "indicator_validity_revocation_eval.py"
CLI_SCRIPT_PATH = REPO_ROOT / "scripts" / "eval_indicator_validity_revocation.py"


def _find_outcome(report, policy_prefix: str, case_id: str):
    summary = next(
        p for p in report.policies_evaluated if p.config.label.startswith(policy_prefix)
    )
    return next(o for o in summary.outcomes if o.case_id == case_id)


def test_module_uses_only_stdlib_and_defines_no_error_classes():
    """Guard pure-stdlib scope and forbid top-level *Error/*Exception classes."""
    tree = ast.parse(EVAL_MODULE_PATH.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            assert not node.name.endswith(("Error", "Exception"))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name in sys.stdlib_module_names
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            top = node.module.split(".", 1)[0]
            assert top in sys.stdlib_module_names


def test_public_symbols_have_docstrings():
    """Every public class, method, property, and function carries a docstring."""
    tree = ast.parse(EVAL_MODULE_PATH.read_text(encoding="utf-8"))
    assert ast.get_docstring(tree) is not None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            assert ast.get_docstring(node) is not None, node.name
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            assert ast.get_docstring(node) is not None, node.name
            for child in node.body:
                if (
                    isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not child.name.startswith("_")
                ):
                    assert ast.get_docstring(child) is not None, f"{node.name}.{child.name}"


def test_parse_utc_timestamp_offsets_dst_and_milliseconds():
    """Timezone-aware RFC 3339 timestamps normalize accurately to UTC milliseconds."""
    dt_pos = parse_utc_timestamp("2026-06-15T14:00:00+02:00")
    dt_z = parse_utc_timestamp("2026-06-15T12:00:00z")
    assert dt_pos == dt_z
    assert format_utc_ms(dt_pos) == "2026-06-15T12:00:00.000Z"

    dt_neg_ms = parse_utc_timestamp("2026-06-15T07:00:00.001-05:00")
    assert format_utc_ms(dt_neg_ms) == "2026-06-15T12:00:00.001Z"

    est = parse_utc_timestamp("2026-03-08T01:30:00-05:00")
    edt = parse_utc_timestamp("2026-03-08T03:30:00-04:00")
    assert (edt - est).total_seconds() == 3600.0


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        "2026-06-15",
        "2026-06-15T12:00:00",
        "2026-06-15 12:00:00",
        "2026-06-15T12:00:00+25:00",
        "2026-06-15T12:00:00+02:60",
        "not-a-date",
        12345,
    ],
)
def test_parse_utc_timestamp_rejects_invalid_and_naive_inputs(bad_value):
    """Malformed and naive timestamps fail closed with ValueError."""
    with pytest.raises(ValueError):
        parse_utc_timestamp(bad_value)  # type: ignore[arg-type]


def test_default_suite_passes_all_hard_invariants_and_honesty_flags():
    """Bundled synthetic suite passes every invariant and reports honest scope flags."""
    report = evaluate_indicator_validity_revocation(seed=698)
    assert report.issue == "#698"
    assert report.source == "synthetic_offline_fixture"
    assert report.hard_invariants_passed is True
    assert report.hard_invariant_failures == ()
    assert report.opencti_behavior_verified is False
    assert report.live_env_executed is False
    assert report.real_llm_executed is False
    assert report.default_duration_recommended is False
    assert report.distinct_from_issue_702 is True
    assert report.tlp_independence.passed is True
    assert report.order_invariance.passed is True
    assert report.ioc_case_count > 0
    assert report.rule_case_count > 0
    assert report.baseline_case_count == 3

    serialized = json.loads(json.dumps(report.to_dict()))
    assert serialized["hard_invariants_passed"] is True
    assert serialized["opencti_behavior_verified"] is False


def test_expiration_and_revocation_stay_orthogonal():
    """Expired indicators never flip revoked=True, and revoked indicators stay revoked."""
    report = evaluate_indicator_validity_revocation()
    for summary in report.policies_evaluated:
        assert summary.expiration_flipped_revoked_count == 0
        assert summary.revocation_lost_count == 0
        assert summary.reputation_side_effect_count == 0

    expired_ioc = _find_outcome(report, "off", "sc-02-ioc-expired-not-revoked")
    assert expired_ioc.expired is True
    assert expired_ioc.effective_revoked is False
    assert expired_ioc.status == "expired"

    revoked_ioc = _find_outcome(report, "off", "sc-03-ioc-revoked-not-expired")
    assert revoked_ioc.expired is False
    assert revoked_ioc.effective_revoked is True
    assert revoked_ioc.status == "revoked"

    both_ioc = _find_outcome(report, "off", "sc-04-ioc-revoked-and-expired")
    assert both_ioc.expired is True
    assert both_ioc.effective_revoked is True
    assert both_ioc.status == "expired_and_revoked"

    rep_ioc = _find_outcome(report, "off", "sc-12-ioc-reputation-distinct-702")
    assert rep_ioc.reputation_signal == "disputed"
    assert rep_ioc.effective_revoked is False
    assert rep_ioc.effective_valid_until is None
    assert rep_ioc.status == "valid"


def test_off_policy_preserves_semantics_with_no_synthetic_valid_until():
    """Policy 'off' never synthesizes valid_until and keeps future/missing anchors clean."""
    report = evaluate_indicator_validity_revocation()
    off_summary = next(p for p in report.policies_evaluated if p.config.policy == "off")
    assert off_summary.synthetic_valid_until_count == 0
    assert off_summary.baseline_preserved_count == off_summary.baseline_cases
    assert off_summary.baseline_mutated_count == 0

    future = _find_outcome(report, "off", "sc-05-ioc-future-valid-from")
    assert future.status == "not_yet_valid"
    assert future.not_yet_valid is True
    assert future.effective_valid_until is None

    with pytest.raises(ValueError):
        ValidityPolicyConfig(policy="off", ioc_duration_days=30)


def test_explicit_duration_differentiates_kind_and_respects_anchors_and_baseline():
    """Fixed-duration policy applies by kind, guards missing/inverted anchors, and keeps baseline verbatim."""
    report = evaluate_indicator_validity_revocation()

    by_valid_from_ioc = _find_outcome(
        report, "explicit_fixed_duration_by_kind:valid_from", "sc-01-ioc-active-utc"
    )
    assert by_valid_from_ioc.computed_valid_until is True
    assert by_valid_from_ioc.effective_valid_until == "2026-07-01T00:00:00.000Z"

    by_valid_from_rule = _find_outcome(
        report, "explicit_fixed_duration_by_kind:valid_from", "sc-13-rule-sigma-active"
    )
    assert by_valid_from_rule.computed_valid_until is True
    assert by_valid_from_rule.effective_valid_until == "2027-05-01T00:00:00.000Z"

    missing_event = _find_outcome(
        report, "explicit_fixed_duration_by_kind:event_date", "sc-09-ioc-missing-anchors"
    )
    assert missing_event.missing_anchor is True
    assert missing_event.computed_valid_until is False
    assert missing_event.effective_valid_until is None

    inverted_event = _find_outcome(
        report, "explicit_fixed_duration_by_kind:event_date", "sc-16-rule-snort-old-event-anchor"
    )
    assert inverted_event.rejected is True
    assert inverted_event.rejection_reason == "computed_valid_until_not_after_valid_from"

    for case_id, expected_until in (
        ("sc-10-ioc-baseline-with-until", "2026-09-01T00:00:00.000Z"),
        ("sc-11-ioc-baseline-without-until", None),
        ("sc-15-rule-suricata-baseline-revoked", "2027-01-01T00:00:00.000Z"),
    ):
        for prefix in (
            "off",
            "baseline_preserve",
            "explicit_fixed_duration_by_kind:valid_from",
            "explicit_fixed_duration_by_kind:publication_date",
            "explicit_fixed_duration_by_kind:event_date",
        ):
            outcome = _find_outcome(report, prefix, case_id)
            assert outcome.baseline_preserved is True
            assert outcome.computed_valid_until is False
            assert outcome.effective_valid_until == expected_until


def test_timezone_boundaries_and_fail_closed_rejections():
    """UTC offset boundaries and invalid naive/inverted timestamps behave as specified."""
    report = evaluate_indicator_validity_revocation()

    exact_boundary = _find_outcome(report, "off", "sc-06-ioc-tz-positive-offset-boundary")
    assert exact_boundary.rejected is False
    assert exact_boundary.expired is True
    assert exact_boundary.effective_revoked is False

    plus_one_ms = _find_outcome(report, "off", "sc-07-ioc-tz-negative-offset-ms")
    assert plus_one_ms.rejected is False
    assert plus_one_ms.expired is False
    assert plus_one_ms.status == "valid"

    for case_id, expected_reason in (
        ("sc-17-invalid-naive-valid-from", "invalid_valid_from"),
        ("sc-18-invalid-naive-valid-until", "invalid_valid_until"),
        ("sc-19-invalid-until-equals-from-tz", "valid_until_not_after_valid_from"),
        ("sc-20-invalid-until-before-from-rule", "valid_until_not_after_valid_from"),
    ):
        outcome = _find_outcome(report, "off", case_id)
        assert outcome.rejected is True
        assert outcome.status == "rejected_invalid_input"
        assert outcome.rejection_reason == expected_reason


def test_tlp_marking_never_alters_validity_or_revocation():
    """Every TLP level yields identical validity and revocation outcomes across policies."""
    base_case = IndicatorCase(
        case_id="tlp-probe",
        indicator_id="indicator--40000000-0000-4000-8000-000000000001",
        indicator_kind="ioc",
        pattern_type="stix",
        origin="ctiparsor",
        as_of="2026-06-15T12:00:00Z",
        valid_from="2026-06-01T00:00:00Z",
        valid_until=None,
        event_date="2026-05-30T00:00:00Z",
        publication_date="2026-06-01T00:00:00Z",
        revoked=False,
        tlp_marking=None,
    )
    for cfg in default_policy_configs():
        ref = evaluate_case(base_case, cfg)
        for marking in TLP_MARKINGS:
            got = evaluate_case(
                IndicatorCase(**{**base_case.to_dict(), "tlp_marking": marking}),
                cfg,
            )
            assert (
                got.status,
                got.effective_valid_from,
                got.effective_valid_until,
                got.effective_revoked,
                got.computed_valid_until,
            ) == (
                ref.status,
                ref.effective_valid_from,
                ref.effective_valid_until,
                ref.effective_revoked,
                ref.computed_valid_until,
            )


def test_order_invariance_holds_across_multiple_seeds():
    """Multiple shuffle seeds produce identical canonical outcomes."""
    for seed in (1, 42, 698, 2026):
        report = evaluate_indicator_validity_revocation(seed=seed)
        assert report.order_invariance.passed is True
        assert report.order_invariance.seed == seed


def test_markdown_renderer_and_cli_outputs(tmp_path: Path):
    """CLI supports default Markdown, --json, --json-out, --markdown-out, and custom --input."""
    report = evaluate_indicator_validity_revocation()
    md = render_markdown_report(report)
    assert md.startswith("# Indicator Validity vs. Revocation Offline Evaluation (#698)")
    assert "opencti_behavior_verified=False" in md
    assert "live_env_executed=False" in md

    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT_PATH),
            "--json",
            "--seed",
            "77",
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
    assert payload["seed"] == 77
    assert payload["hard_invariants_passed"] is True
    assert json.loads(json_out.read_text(encoding="utf-8"))["seed"] == 77
    assert md_out.read_text(encoding="utf-8").startswith("# Indicator Validity")

    custom_input = tmp_path / "custom.json"
    custom_input.write_text(
        json.dumps(
            {
                "suite_name": "custom-smoke",
                "cases": [c.to_dict() for c in build_synthetic_cases()[:4]],
            }
        ),
        encoding="utf-8",
    )
    custom_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT_PATH), "--input", str(custom_input), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert custom_proc.returncode == 0, custom_proc.stderr
    custom_payload = json.loads(custom_proc.stdout)
    assert custom_payload["source"] == "custom_json_input"
    assert custom_payload["suite_name"] == "custom-smoke"
    assert custom_payload["total_cases"] == 4


@pytest.mark.parametrize(
    "bad_payload",
    [
        "not json",
        "{}",
        json.dumps({"cases": []}),
        json.dumps({"cases": [{"case_id": "x"}]}),
        json.dumps(
            {
                "cases": [
                    {
                        "case_id": "naive-as-of",
                        "indicator_id": "indicator--1",
                        "indicator_kind": "ioc",
                        "pattern_type": "stix",
                        "as_of": "2026-06-15T12:00:00",
                    }
                ]
            }
        ),
        json.dumps(
            {
                "cases": [
                    {
                        "case_id": "bad-tlp",
                        "indicator_id": "indicator--1",
                        "indicator_kind": "ioc",
                        "pattern_type": "stix",
                        "as_of": "2026-06-15T12:00:00Z",
                        "tlp_marking": "TLP:UNKNOWN",
                    }
                ]
            }
        ),
    ],
)
def test_cli_returns_exit_code_2_on_invalid_input(tmp_path: Path, bad_payload: str):
    """Invalid custom JSON inputs exit cleanly with status code 2."""
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(bad_payload, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT_PATH), "--input", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert proc.stderr.startswith("error:")


def test_cli_returns_exit_code_2_on_missing_input(tmp_path: Path):
    """A nonexistent --input path exits cleanly with status code 2."""
    proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT_PATH), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert proc.stderr.startswith("error:")
