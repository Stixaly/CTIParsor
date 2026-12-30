# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the offline contextualized IoC feedback evaluation harness (#702)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

from evaluation import ioc_contextual_feedback_eval as mod
from scripts import eval_ioc_contextual_feedback as cli

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESS_PATH = REPO_ROOT / "evaluation" / "ioc_contextual_feedback_eval.py"
CLI_PATH = REPO_ROOT / "scripts" / "eval_ioc_contextual_feedback.py"


DocstringNode = ast.AsyncFunctionDef | ast.FunctionDef | ast.ClassDef | ast.Module


def _public_callables_and_classes(path: Path) -> list[tuple[str, DocstringNode]]:
    """Collect public classes, methods, properties, and functions in a module."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[str, DocstringNode]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            found.append((node.name, node))
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            found.append((node.name, node))
            for child in node.body:
                if (
                    isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not child.name.startswith("_")
                ):
                    found.append((f"{node.name}.{child.name}", child))
    return found


def test_harness_uses_only_python_stdlib():
    tree = ast.parse(HARNESS_PATH.read_text(encoding="utf-8"), filename=str(HARNESS_PATH))
    stdlib = sys.stdlib_module_names
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module.split(".", 1)[0])
    non_stdlib = imported - stdlib
    assert non_stdlib == set(), f"Unexpected non-stdlib imports: {sorted(non_stdlib)}"


def test_harness_defines_no_top_level_error_or_exception_classes():
    tree = ast.parse(HARNESS_PATH.read_text(encoding="utf-8"), filename=str(HARNESS_PATH))
    bad = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert bad == []


@pytest.mark.parametrize("path", [HARNESS_PATH, CLI_PATH])
def test_module_and_public_symbols_have_docstrings(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    assert ast.get_docstring(tree) is not None
    missing = [
        name for name, node in _public_callables_and_classes(path) if ast.get_docstring(node) is None
    ]
    assert missing == [], f"Missing docstrings in {path.name}: {missing}"


def test_default_evaluation_passes_all_invariants_and_exact_summary():
    report = mod.evaluate_contextual_feedback(seed=702)
    assert report.issue_number == 702
    assert report.source == mod.SOURCE_SYNTHETIC
    assert report.scenario_count == 8
    assert report.baseline_object_count == 2
    assert report.baseline_mutated is False
    assert report.order_invariant is True
    assert report.auto_pipeline_feedback_enabled is False
    assert report.live_env_executed is False
    assert report.real_llm_executed is False
    assert report.all_invariants_passed is True
    assert len(report.invariants) == 10
    assert all(inv.passed for inv in report.invariants)

    c_sum = report.contextual_summary
    n_sum = report.naive_collapse_summary
    assert c_sum.raw_sightings == 15
    assert c_sum.deduplicated_sightings == 12
    assert c_sum.duplicate_sightings_collapsed == 3
    assert c_sum.single_sighting_malicious_promotions == 0
    assert c_sum.false_global_benign_promotions == 0
    assert c_sum.false_global_revocations == 0
    assert c_sum.cross_report_confidence_zeroings == 0
    assert c_sum.unauthorized_global_promotions == 0
    assert c_sum.expired_judgments_still_active == 0
    assert c_sum.contradictions_preserved == 1
    assert c_sum.contradictions_collapsed == 0
    assert c_sum.authorized_global_decisions_applied == 1
    assert c_sum.denied_global_decisions == 3
    assert c_sum.reversals_applied == 2
    assert c_sum.reversals_denied == 1
    assert c_sum.destructive_reversals == 0
    assert c_sum.indicator_validity_conflations == 0
    assert c_sum.baseline_mutations == 0

    assert n_sum.single_sighting_malicious_promotions == 2
    assert n_sum.false_global_benign_promotions == 6
    assert n_sum.false_global_revocations == 6
    assert n_sum.cross_report_confidence_zeroings == 9
    assert n_sum.unauthorized_global_promotions == 3
    assert n_sum.expired_judgments_still_active == 1
    assert n_sum.contradictions_collapsed == 2
    assert n_sum.destructive_reversals == 2
    assert n_sum.indicator_validity_conflations == 1
    assert n_sum.baseline_mutations == 2

    readiness = report.readiness
    assert readiness.consultable_history_only is True
    assert readiness.before_after_false_negative_count == "not_measured"
    assert readiness.before_after_false_positive_count == "not_measured"
    assert readiness.historical_report_impact_count == "not_measured"
    assert readiness.cross_tenant_drift_rate == "not_measured"


def test_opposing_contexts_preserved_and_report_confidence_isolated():
    report = mod.evaluate_contextual_feedback()
    sc2 = next(s for s in report.scenarios if s.scenario_id == "sc-02-opposing-contexts-preserved")
    view = sc2.ioc_views[0]
    assert view.ioc_key == "cdn-edge.example"
    assert view.active_contradiction is True
    assert view.effective_global_state == "contradicted_contextual"
    assert view.global_benign is False
    assert view.global_revoked is False
    assert view.global_confidence_zeroed is False
    assert view.active_judgments_by_scope == {
        "corp-internal-cdn": ("benign_in_context",),
        "external-c2-case-b": ("malicious_in_context",),
    }
    assert view.report_states["rep-02-external"]["confidence"] == 88
    assert view.report_states["rep-02-external"]["revoked"] is False


def test_expiration_drops_from_active_view_without_altering_indicator_validity():
    report = mod.evaluate_contextual_feedback(as_of="2026-12-30T00:00:00Z")
    sc6 = next(s for s in report.scenarios if s.scenario_id == "sc-06-expiration-distinct-from-indicator-validity")
    view = sc6.ioc_views[0]
    assert view.expired_judgment_ids == ("jd-06-expired",)
    assert view.active_judgments_by_scope == {"external-telemetry": ("malicious_in_context",)}
    assert view.active_contradiction is False
    assert view.distinct_from_indicator_validity is True
    assert view.indicator_valid_until_refs == ("2027-06-01T00:00:00Z",)
    assert view.report_states["rep-06"]["indicator_valid_until"] == "2027-06-01T00:00:00Z"
    assert sc6.judgment_history_count == 2


def test_reversal_audits_decision_against_issuance_time_and_preserves_history():
    report = mod.evaluate_contextual_feedback()
    sc7 = next(s for s in report.scenarios if s.scenario_id == "sc-07-reversible-judgment-and-decision")
    view = sc7.ioc_views[0]
    assert view.global_benign is False
    assert view.effective_global_state == "contextual_only"
    assert view.reversed_judgment_ids == ("jd-07a",)
    assert view.active_judgments_by_scope == {"ctx-west": ("benign_in_context",)}
    assert sc7.judgment_history_count == 2
    assert sc7.decision_history_count == 1
    assert sc7.reversal_history_count == 3

    decision = sc7.decision_audits[0]
    assert decision.authorized is True
    assert decision.reversed is True
    assert decision.expired is False
    assert decision.effective_action == "reversed"
    assert decision.denial_reasons == ()

    denied_rev = next(r for r in sc7.reversal_audits if r.reversal_id == "rv-07-viewer-denied")
    assert denied_rev.applied is False
    assert denied_rev.denial_reason == "unauthorized_role"


def test_adr0090_baseline_sha256_preserved():
    report = mod.evaluate_contextual_feedback()
    sc8 = next(s for s in report.scenarios if s.scenario_id == "sc-08-adr0090-baseline-preservation")
    assert sc8.baseline_mutated is False
    assert sc8.baseline_sha256_before == sc8.baseline_sha256_after
    ip_view = next(v for v in sc8.ioc_views if v.ioc_key == "203.0.113.55")
    assert ip_view.global_revoked is False
    assert ip_view.report_states["rep-08-baseline"]["confidence"] == 85
    assert ip_view.report_states["rep-08-baseline"]["revoked"] is False


def test_seed_determinism_and_custom_json_round_trip(tmp_path: Path):
    r1 = mod.evaluate_contextual_feedback(seed=17)
    r2 = mod.evaluate_contextual_feedback(seed=17)
    assert r1.to_dict() == r2.to_dict()

    payload = {
        "as_of": "2026-12-30T00:00:00Z",
        "scenarios": [sc.to_dict() for sc in mod.default_synthetic_scenarios()[:2]],
    }
    in_path = tmp_path / "custom.json"
    in_path.write_text(json.dumps(payload), encoding="utf-8")
    custom_report = mod.evaluate_contextual_feedback(in_path, seed=99)
    assert custom_report.source == mod.SOURCE_CUSTOM
    assert custom_report.scenario_count == 2
    assert custom_report.order_invariant is True
    assert custom_report.all_invariants_passed is True


def test_non_reversible_judgment_and_url_normalization(tmp_path: Path):
    payload = {
        "as_of": "2026-12-30T00:00:00Z",
        "scenarios": [
            {
                "scenario_id": "sc-url-nonrev",
                "title": "URL normalization and non-reversible judgment",
                "description": "Verifies urlsplit normalization and non-reversible denial.",
                "sightings": [
                    {
                        "sighting_id": "s1",
                        "ioc_key": "HTTPS://Portal.EXAMPLE:8443/PathA",
                        "ioc_type": "url",
                        "context_id": "ctx-1",
                        "source": "proxy",
                        "event_id": "e1",
                        "observed_at": "2026-12-20T00:00:00Z",
                        "telemetry_summary": "Upper-case scheme and host.",
                    },
                    {
                        "sighting_id": "s2",
                        "ioc_key": "https://portal.example:8443/PathA",
                        "ioc_type": "url",
                        "context_id": "ctx-1",
                        "source": "proxy",
                        "event_id": "e1",
                        "observed_at": "2026-12-20T00:01:00Z",
                        "telemetry_summary": "Normalized duplicate with case-sensitive path.",
                    },
                ],
                "judgments": [
                    {
                        "judgment_id": "j1",
                        "ioc_key": "https://portal.example:8443/PathA",
                        "ioc_type": "url",
                        "scope": "ctx-1",
                        "verdict": "false_positive_in_context",
                        "date": "2026-12-20T01:00:00Z",
                        "source": "audit",
                        "author": "lead",
                        "author_role": "senior_analyst",
                        "expiration": None,
                        "rationale": "Locked judgment.",
                        "reversible": False,
                    }
                ],
                "reversals": [
                    {
                        "reversal_id": "r1",
                        "target_layer": "analyst_judgment",
                        "target_id": "j1",
                        "actor": "admin-1",
                        "actor_role": "admin",
                        "date": "2026-12-21T00:00:00Z",
                        "rationale": "Attempt to reverse non-reversible record.",
                    }
                ],
            }
        ],
    }
    in_path = tmp_path / "url_case.json"
    in_path.write_text(json.dumps(payload), encoding="utf-8")
    report = mod.evaluate_contextual_feedback(in_path)
    sc = report.scenarios[0]
    assert sc.ioc_views[0].ioc_key == "https://portal.example:8443/PathA"
    assert sc.ioc_views[0].raw_sighting_count == 2
    assert sc.ioc_views[0].deduplicated_sighting_count == 1
    assert sc.reversal_audits[0].applied is False
    assert sc.reversal_audits[0].denial_reason == "target_not_reversible"


def test_cli_outputs_and_invalid_input_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    code = cli.main(["--json", "--json-out", str(json_out), "--markdown-out", str(md_out)])
    assert code == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    assert stdout_payload["all_invariants_passed"] is True
    assert json.loads(json_out.read_text(encoding="utf-8")) == stdout_payload
    assert md_out.read_text(encoding="utf-8").startswith("# Contextualized IoC Feedback Offline Evaluation (#702)")

    bad_path = tmp_path / "bad.json"
    bad_path.write_text('{"scenarios": "not-a-list"}', encoding="utf-8")
    bad_code = cli.main(["--input", str(bad_path)])
    assert bad_code == 2
    assert "error:" in capsys.readouterr().err

    missing_code = cli.main(["--input", str(tmp_path / "does-not-exist.json")])
    assert missing_code == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"scenarios": []},
        {"as_of": "not-a-date", "scenarios": [{"scenario_id": "s", "title": "t", "description": "d"}]},
        {
            "scenarios": [
                {
                    "scenario_id": "s1",
                    "title": "t",
                    "description": "d",
                    "judgments": [
                        {
                            "judgment_id": "j1",
                            "ioc_key": "203.0.113.1",
                            "ioc_type": "ipv4-addr",
                            "scope": "ctx",
                            "verdict": "invalid_verdict",
                            "date": "2026-12-20T00:00:00Z",
                            "source": "src",
                            "author": "a",
                            "author_role": "analyst",
                            "expiration": None,
                            "rationale": "r",
                        }
                    ],
                }
            ]
        },
        {
            "scenarios": [
                {
                    "scenario_id": "s1",
                    "title": "t",
                    "description": "d",
                    "reports": [
                        {
                            "report_id": "r1",
                            "ioc_key": "203.0.113.1",
                            "ioc_type": "ipv4-addr",
                            "context_id": "ctx",
                            "confidence": 101,
                        }
                    ],
                }
            ]
        },
    ],
)
def test_invalid_custom_payloads_raise_value_or_type_error(tmp_path: Path, payload: object):
    bad_file = tmp_path / "invalid.json"
    bad_file.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises((ValueError, TypeError)):
        mod.load_scenarios_from_json(bad_file)
