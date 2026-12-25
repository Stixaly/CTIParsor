"""Tests for the manual vs assisted STIX pilot protocol and harness (#1423)."""
from __future__ import annotations

import json
import math
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from evaluation.assisted_vs_manual import (
    EVALUATION_SOURCE,
    PROTOCOL_SCHEMA_VERSION,
    LayerCounts,
    PilotProtocolSpec,
    PilotSessionRecord,
    SessionTelemetry,
    bootstrap_confidence_interval,
    compute_layer_scores,
    default_synthetic_pilot_fixture,
    evaluate_assisted_vs_manual,
    summarize_time_totals,
    validate_pilot_protocol,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_assisted_vs_manual.py"


def _make_telemetry(**overrides: float | int) -> SessionTelemetry:
    base: dict[str, float | int] = {
        "active_human_seconds": 100.0,
        "machine_wait_seconds": 10.0,
        "pause_seconds": 5.0,
        "accepted_count": 3,
        "corrected_count": 2,
        "rejected_count": 1,
        "manual_added_count": 4,
        "bulk_decided_count": 2,
    }
    base.update(overrides)
    return SessionTelemetry(**base)  # type: ignore[arg-type]


def test_default_synthetic_fixture_is_valid_and_unexecuted() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    assert len(sessions) == 8
    report = evaluate_assisted_vs_manual(spec, sessions, seed=1423, iterations=500)

    assert report.schema_version == PROTOCOL_SCHEMA_VERSION
    assert report.source == EVALUATION_SOURCE
    assert report.human_pilot_executed is False
    assert report.protocol_validation.valid is True
    assert report.protocol_validation.errors == ()
    assert report.protocol_validation.unique_analysts == 2
    assert report.protocol_validation.single_analyst_bias_risk is False
    assert report.protocol_validation.counterbalanced is True
    assert report.paired_report_count == 4
    assert report.excluded_unpaired_reports == ()
    assert report.active_time_delta_ci is not None
    assert report.total_time_delta_ci is not None
    assert report.active_time_delta_ci.mean < 0.0
    assert report.total_time_delta_ci.mean < 0.0
    assert any("human_pilot_executed=False" in item for item in report.limitations)

    as_dict = report.to_dict()
    assert as_dict["human_pilot_executed"] is False
    assert as_dict["paired_report_count"] == 4
    assert spec.to_dict()["protocol_id"] == spec.protocol_id
    assert sessions[0].to_dict()["telemetry"]["total_elapsed_seconds"] == pytest.approx(2580.0)


def test_synthetic_source_refuses_human_pilot_executed_flag() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    with pytest.raises(ValueError, match="human_pilot_executed"):
        evaluate_assisted_vs_manual(
            spec,
            sessions,
            source=EVALUATION_SOURCE,
            human_pilot_executed=True,
        )


def test_protocol_rejects_prior_annotated_contamination() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    contaminated_spec = replace(spec, prior_annotated_report_ids=("syn-rpt-001",))
    result = validate_pilot_protocol(contaminated_spec, sessions)
    assert result.valid is False
    assert any("Contamination" in err and "syn-rpt-001" in err for err in result.errors)


@pytest.mark.parametrize(
    "field_name",
    ["protocol_id", "deliverables_spec", "annotation_rules_version", "stop_conditions"],
)
def test_protocol_rejects_missing_comparability_fields(field_name: str) -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    values = dict(spec.__dict__)
    values[field_name] = "   "
    bad_spec = PilotProtocolSpec(**values)
    result = validate_pilot_protocol(bad_spec, sessions)
    assert result.valid is False
    assert any(field_name in err for err in result.errors)


def test_protocol_rejects_empty_and_disallowed_report_ids() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    empty_rid = replace(sessions[0], report_id="  ")
    res_empty = validate_pilot_protocol(spec, (empty_rid, *sessions[1:]))
    assert res_empty.valid is False
    assert any("empty report_id" in err for err in res_empty.errors)

    bad_rid = replace(sessions[0], report_id="unknown-rpt-999")
    res_disallowed = validate_pilot_protocol(spec, (bad_rid, *sessions[1:]))
    assert res_disallowed.valid is False
    assert any("allowed_report_ids" in err for err in res_disallowed.errors)


def test_protocol_emits_single_analyst_bias_warning() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    one_analyst = tuple(replace(s, analyst_id="analyst-solo") for s in sessions)
    result = validate_pilot_protocol(spec, one_analyst)
    assert result.valid is True
    assert result.unique_analysts == 1
    assert result.single_analyst_bias_risk is True
    assert any("Single-analyst bias risk" in warn for warn in result.warnings)


def test_protocol_detects_non_counterbalanced_orders() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    all_manual_first = tuple(
        replace(s, order_index=0 if s.mode == "manual" else 1) for s in sessions
    )
    unbalanced_spec = PilotProtocolSpec(
        **{
            **spec.__dict__,
            "crossover_batches": (("batch-a", "AB"), ("batch-b", "AB")),
        }
    )
    result = validate_pilot_protocol(unbalanced_spec, all_manual_first)
    assert result.valid is True
    assert result.counterbalanced is False
    assert any("not counterbalanced" in warn.lower() for warn in result.warnings)


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("active_human_seconds", -1.0),
        ("machine_wait_seconds", -0.1),
        ("pause_seconds", math.nan),
        ("active_human_seconds", math.inf),
        ("accepted_count", -1),
        ("corrected_count", True),
        ("rejected_count", -2),
        ("manual_added_count", -3),
        ("bulk_decided_count", -4),
    ],
)
def test_telemetry_validates_non_negative_values(field_name: str, bad_value: float | int) -> None:
    with pytest.raises(ValueError, match=field_name):
        _make_telemetry(**{field_name: bad_value})


def test_telemetry_total_elapsed_seconds() -> None:
    tel = _make_telemetry(active_human_seconds=120.5, machine_wait_seconds=30.0, pause_seconds=9.5)
    assert tel.total_elapsed_seconds == pytest.approx(160.0)
    assert tel.to_dict()["total_elapsed_seconds"] == pytest.approx(160.0)


def test_session_record_and_layer_counts_validation() -> None:
    with pytest.raises(ValueError, match="mode"):
        PilotSessionRecord(
            session_id="s1",
            report_id="r1",
            batch_id="b1",
            analyst_id="a1",
            mode="hybrid",
            order_index=0,
            telemetry=_make_telemetry(),
            layer_counts=(),
        )
    with pytest.raises(ValueError, match="order_index"):
        PilotSessionRecord(
            session_id="s1",
            report_id="r1",
            batch_id="b1",
            analyst_id="a1",
            mode="manual",
            order_index=-1,
            telemetry=_make_telemetry(),
            layer_counts=(),
        )
    with pytest.raises(ValueError, match="layer"):
        LayerCounts(layer="  ", tp=1, fp=0, fn=0)
    with pytest.raises(ValueError, match="tp"):
        LayerCounts(layer="entities", tp=-1, fp=0, fn=0)


def test_paired_vs_unpaired_handling_and_action_aggregation() -> None:
    spec, sessions = default_synthetic_pilot_fixture()
    # Drop the assisted session for syn-rpt-004 so syn-rpt-004 becomes unpaired.
    trimmed = tuple(s for s in sessions if not (s.report_id == "syn-rpt-004" and s.mode == "assisted"))
    report = evaluate_assisted_vs_manual(spec, trimmed, seed=1423, iterations=300)

    assert report.paired_report_count == 3
    assert report.excluded_unpaired_reports == ("syn-rpt-004",)
    assert any("Excluded 1 unpaired" in item for item in report.limitations)

    assert report.action_totals["manual"]["manual_added"] == 42 + 36 + 51
    assert report.action_totals["manual"]["bulk_decided"] == 0
    assert report.action_totals["assisted"]["accepted"] == 34 + 28 + 40
    assert report.action_totals["assisted"]["corrected"] == 6 + 5 + 8
    assert report.action_totals["assisted"]["rejected"] == 5 + 4 + 7
    assert report.action_totals["assisted"]["manual_added"] == 7 + 6 + 9
    assert report.action_totals["assisted"]["bulk_decided"] == 14 + 10 + 16

    times = summarize_time_totals(trimmed)
    assert times["manual"]["machine_wait_seconds"] == pytest.approx(0.0)
    assert times["assisted"]["machine_wait_seconds"] == pytest.approx(145.0 + 130.0 + 165.0)


def test_bootstrap_confidence_interval_is_deterministic_and_validated() -> None:
    deltas = [-1140.0, -900.0, -1260.0, -960.0]
    ci_a = bootstrap_confidence_interval(deltas, seed=1423, iterations=1000)
    ci_b = bootstrap_confidence_interval(deltas, seed=1423, iterations=1000)
    assert ci_a == ci_b
    assert ci_a.low <= ci_a.mean <= ci_a.high
    assert ci_a.iterations == 1000
    assert ci_a.seed == 1423

    single = bootstrap_confidence_interval([-42.0], seed=7, iterations=50)
    assert single.mean == single.low == single.high == pytest.approx(-42.0)

    with pytest.raises(ValueError, match="non-empty"):
        bootstrap_confidence_interval([])
    with pytest.raises(ValueError, match="iterations"):
        bootstrap_confidence_interval(deltas, iterations=0)
    with pytest.raises(ValueError, match="alpha"):
        bootstrap_confidence_interval(deltas, alpha=1.0)


def test_compute_layer_scores_including_zero_denominators() -> None:
    scores = compute_layer_scores(LayerCounts(layer="ttps", tp=6, fp=2, fn=4))
    assert scores["precision"] == pytest.approx(0.75)
    assert scores["recall"] == pytest.approx(0.6)
    assert scores["f1"] == pytest.approx(2 * 0.75 * 0.6 / (0.75 + 0.6))

    zero = compute_layer_scores(LayerCounts(layer="empty", tp=0, fp=0, fn=0))
    assert zero == {"precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_cli_help_json_and_file_outputs(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(CLI), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    for flag in ("--json", "--out-json", "--out-md", "--seed", "--iterations"):
        assert flag in help_proc.stdout

    out_json = tmp_path / "pilot.json"
    out_md = tmp_path / "pilot.md"
    run_proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--json",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--seed",
            "1423",
            "--iterations",
            "500",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_proc.returncode == 0, run_proc.stderr

    payload = json.loads(run_proc.stdout)
    file_payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload == file_payload
    assert payload["report"]["source"] == EVALUATION_SOURCE
    assert payload["report"]["human_pilot_executed"] is False
    assert payload["report"]["active_time_delta_ci"]["seed"] == 1423
    assert payload["report"]["active_time_delta_ci"]["iterations"] == 500
    assert payload["report"]["paired_report_count"] == 4

    md = out_md.read_text(encoding="utf-8")
    assert "human_pilot_executed=False" in md
    assert "Time Separation" in md
    assert "Analyst Action Totals" in md
    assert "Per-Layer Quality Comparison" in md
