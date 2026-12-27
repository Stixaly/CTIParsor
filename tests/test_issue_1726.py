# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the offline L1-L5 detection evidence matrix prototype (#1726)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.detection_evidence_matrix import (
    ABLATION_NO_DEDUP,
    ABLATION_NO_EXPIRATION_CHECK,
    ABLATION_NO_INVENTORY,
    DEFAULT_AS_OF_DATE,
    NOT_MEASURABLE,
    STATE_NO,
    STATE_NOT_APPLICABLE,
    STATE_UNKNOWN,
    STATE_YES,
    VIEW_ARTIFACT_SCORE_ONLY,
    VIEW_DATED_EVIDENCE_MATRIX,
    VIEW_SCORE_PLUS_DECLARED_PREREQS,
    DimensionEvidence,
    EvidenceRecord,
    apply_record_invariants,
    build_synthetic_detection_fixtures,
    evaluate_detection_matrix,
    evaluate_evidence_matrix,
    load_detection_matrix_input,
    redact_matrix_export,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_detection_evidence.py"


def _dim(state: str = STATE_YES, note: str = "test justification") -> DimensionEvidence:
    return DimensionEvidence(state=state, justification=note)


def _record(**overrides: object) -> EvidenceRecord:
    base: dict[str, object] = {
        "procedure_ref": "proc-test-1",
        "rule_id": "rule-test-1",
        "rule_revision": "rev-1",
        "rule_format": "sigma",
        "pseudonymized_env": "env-lab-01",
        "as_of_date": DEFAULT_AS_OF_DATE,
        "artifact_coverage_score": 0.77,
        "l1": _dim(STATE_YES),
        "l2": _dim(STATE_YES),
        "l3": _dim(STATE_YES),
        "l4": _dim(STATE_YES),
        "l5": DimensionEvidence(
            state=STATE_YES,
            justification="lab pass",
            evidence_date="2026-11-01",
            valid_days=60,
            rule_revision_tested="rev-1",
            negative_control_passed=True,
            positive_detection_passed=True,
            false_alert_count=0,
        ),
        "adjudicated_l2": STATE_YES,
    }
    base.update(overrides)
    return EvidenceRecord(**base)  # type: ignore[arg-type]


def test_independent_l1_l2_and_no_l5_inference_from_l4() -> None:
    fixtures = build_synthetic_detection_fixtures()
    by_id = {rec.rule_id: rec for rec in fixtures}

    mismatch = by_id["sig-002"]
    assert mismatch.l1.state == STATE_YES
    assert mismatch.l2.state == STATE_NO

    untagged = by_id["sig-003"]
    assert untagged.l1.state == STATE_NO
    assert untagged.l2.state == STATE_YES
    assert untagged.l5.state == STATE_YES

    active_untested = by_id["sig-009"]
    assert active_untested.l4.state == STATE_YES
    assert active_untested.l5.state == STATE_UNKNOWN
    effective = apply_record_invariants(active_untested)
    assert effective.l4.state == STATE_YES
    assert effective.l5.state == STATE_UNKNOWN
    assert effective.l5.state != STATE_NO


def test_expiration_reverts_to_unknown_and_never_to_no() -> None:
    rec = _record(
        l5=DimensionEvidence(
            state=STATE_YES,
            justification="old lab run",
            evidence_date="2026-06-01",
            valid_days=90,
            rule_revision_tested="rev-1",
            negative_control_passed=True,
            positive_detection_passed=True,
        ),
    )
    effective = apply_record_invariants(rec, as_of_date="2026-11-15")
    assert effective.l5.state == STATE_UNKNOWN
    assert effective.l5.expired is True
    assert any("expired:" in note for note in effective.l5.notes)

    fresh = apply_record_invariants(rec, as_of_date="2026-08-30")
    assert fresh.l5.state == STATE_YES
    assert fresh.l5.expired is False


def test_revision_mismatch_invalidates_l5_back_to_unknown() -> None:
    rec = _record(
        rule_revision="rev-2",
        l5=DimensionEvidence(
            state=STATE_YES,
            justification="tested old rev",
            evidence_date="2026-11-10",
            valid_days=60,
            rule_revision_tested="rev-1",
            negative_control_passed=True,
            positive_detection_passed=True,
        ),
    )
    effective = apply_record_invariants(rec)
    assert effective.l5.state == STATE_UNKNOWN
    assert effective.l5.revision_mismatch is True
    assert any("revision_mismatch:" in note for note in effective.l5.notes)


def test_artifact_coverage_score_preserved_unchanged() -> None:
    rec = _record(
        artifact_coverage_score=0.63125,
        rule_revision="rev-9",
        l3=_dim(STATE_NO, "missing telemetry"),
        l4=_dim(STATE_NO, "inactive"),
    )
    result = evaluate_evidence_matrix((rec,), as_of_date=DEFAULT_AS_OF_DATE)
    assert result.records[0].artifact_coverage_score == 0.63125
    assert result.records[0].l5.state == STATE_UNKNOWN
    assert result.records[0].l5.revision_mismatch is True


def test_missing_source_inactive_rule_and_not_applicable_states() -> None:
    result = evaluate_detection_matrix()
    by_id = {rec.rule_id: rec for rec in result.records}

    assert by_id["sig-004"].l3.state == STATE_NO
    assert by_id["sig-005"].l4.state == STATE_NO
    assert by_id["yara-203"].l1.state == STATE_NOT_APPLICABLE
    assert by_id["sur-102"].l5.negative_control_passed is False
    assert by_id["sig-006"].l5.state == STATE_UNKNOWN
    assert by_id["sig-006"].l5.expired is True
    assert by_id["sig-007"].l5.state == STATE_UNKNOWN
    assert by_id["sig-007"].l5.revision_mismatch is True


def test_views_ablations_dedup_and_formats() -> None:
    result = evaluate_detection_matrix()
    assert result.real_env_connected is False
    assert result.real_llm_executed is False
    assert dict(result.format_counts) == {"sigma": 10, "suricata": 2, "yara": 3}

    artifact_view = result.get_view(VIEW_ARTIFACT_SCORE_ONLY)
    prereqs_view = result.get_view(VIEW_SCORE_PLUS_DECLARED_PREREQS)
    dated_view = result.get_view(VIEW_DATED_EVIDENCE_MATRIX)

    assert artifact_view.contradicted_positive_count > 0
    assert artifact_view.unsupported_positive_count > 0
    assert prereqs_view.positive_prediction_count <= artifact_view.positive_prediction_count
    assert dated_view.contradicted_positive_rate == 0.0
    assert dated_view.unsupported_positive_rate == 0.0
    assert dated_view.demonstrated_detection_count == 5
    assert dated_view.negative_control_false_alert_count == 2

    no_exp = result.get_ablation(ABLATION_NO_EXPIRATION_CHECK)
    no_dedup = result.get_ablation(ABLATION_NO_DEDUP)
    no_inv = result.get_ablation(ABLATION_NO_INVENTORY)

    assert no_exp.positive_prediction_count == dated_view.positive_prediction_count + 1
    assert no_dedup.deduped_record_count == dated_view.deduped_record_count + 2
    assert no_inv.unknown_share_map()["L4"] == 1.0


def test_empty_denominators_return_none_and_not_measurable() -> None:
    result = evaluate_evidence_matrix((), as_of_date=DEFAULT_AS_OF_DATE)
    dated = result.get_view(VIEW_DATED_EVIDENCE_MATRIX)

    assert dated.contradicted_positive_rate is None
    assert dated.unsupported_positive_rate is None
    assert dated.l2_precision is None
    assert dated.l2_recall is None
    assert dated.tested_procedure_share is None
    assert dated.demonstrated_detection_share is None
    assert all(val is None for _, val in dated.unknown_share_by_dimension)
    assert dated.measurable_map()["contradicted_positive_rate"] == NOT_MEASURABLE
    assert dated.measurable_map()["l2_precision"] == NOT_MEASURABLE

    md = render_markdown_report(result)
    assert NOT_MEASURABLE in md


def test_redact_matrix_export_strips_raw_identifiers() -> None:
    rec = _record(
        pseudonymized_env="corp-prod-west-1",
        raw_hostname="secret-host.internal.example",
        raw_env_label="production-finance",
    )
    result = evaluate_evidence_matrix((rec,), as_of_date=DEFAULT_AS_OF_DATE)
    exported = redact_matrix_export(result)

    assert exported["redacted_export"] is True
    record_json = exported["records"][0]
    assert "raw_hostname" not in record_json
    assert "raw_env_label" not in record_json
    assert record_json["pseudonymized_env"].startswith("env-")
    assert record_json["pseudonymized_env"] != "corp-prod-west-1"
    serialized = json.dumps(exported)
    assert "secret-host.internal.example" not in serialized
    assert "production-finance" not in serialized


def test_input_validation_and_loader(tmp_path: Path) -> None:
    rec = _record()
    payload = {
        "as_of_date": DEFAULT_AS_OF_DATE,
        "real_env_connected": False,
        "real_llm_executed": False,
        "records": [rec.to_dict()],
    }
    in_file = tmp_path / "valid.json"
    in_file.write_text(json.dumps(payload), encoding="utf-8")
    loaded, as_of, env_conn, llm_exec = load_detection_matrix_input(in_file)
    assert len(loaded) == 1
    assert as_of == DEFAULT_AS_OF_DATE
    assert env_conn is False
    assert llm_exec is False

    bad_payload = {"records": [{"bad": True}]}
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps(bad_payload), encoding="utf-8")
    with pytest.raises(ValueError):
        load_detection_matrix_input(bad_file)


def test_cli_flags_and_invalid_input(tmp_path: Path) -> None:
    help_res = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_res.returncode == 0
    assert "--as-of" in help_res.stdout
    assert "--out-json" in help_res.stdout

    out_json = tmp_path / "matrix.json"
    out_md = tmp_path / "matrix.md"
    run_res = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--as-of",
            "2026-12-01",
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
    assert run_res.returncode == 0
    data = json.loads(run_res.stdout)
    assert data["redacted_export"] is True
    assert data["as_of_date"] == "2026-12-01"
    assert "raw_hostname" not in json.dumps(data)
    assert out_json.exists()
    assert out_md.exists()
    assert "# Offline L1-L5 Detection Evidence Matrix Report (#1726)" in out_md.read_text(
        encoding="utf-8"
    )

    bad_file = tmp_path / "invalid.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    err_res = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert err_res.returncode == 1
    assert "error:" in err_res.stderr
