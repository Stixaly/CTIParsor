"""Unit and CLI tests for campaign F1 funnel diagnostics (#1366)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.campaign_f1_diag import (
    ALL_OUTCOME_STAGES,
    DEFAULT_SYNTHETIC_DATASET_VERSION,
    EVALUATOR_VERSION,
    FUNNEL_STAGES,
    STAGE_INSUFFICIENT_TRACE,
    UNMATCHED_CATEGORIES,
    analyze_campaign_diagnostics,
    build_synthetic_campaign_fixtures,
    classify_unmatched_prediction,
    compare_campaign_review_rebuild,
    find_first_divergence,
    render_markdown_report,
    run_diagnostics,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "diag_campaign_f1.py"


def _stages_fail(fail_stage: str, *, reason: str = "dropped") -> dict[str, object]:
    out: dict[str, object] = {}
    seen_fail = False
    for stage in FUNNEL_STAGES:
        if stage == fail_stage:
            out[stage] = {"status": "fail", "reason": reason}
            seen_fail = True
        elif not seen_fail:
            out[stage] = "pass"
        else:
            out[stage] = "missing"
    return out


# ── Funnel first-divergence detection ─────────────────────────────────────────


@pytest.mark.parametrize("stage", FUNNEL_STAGES)
def test_find_first_divergence_detects_every_stage(stage: str) -> None:
    first, reason, _detail, _missing, parsed, _emitted = find_first_divergence(
        _stages_fail(stage, reason=f"fail_{stage}"),
        matched=False,
    )
    assert first == stage
    assert reason == f"fail_{stage}"
    assert len(parsed) == len(FUNNEL_STAGES)


def test_find_first_divergence_returns_insufficient_trace_when_missing_before_fail() -> None:
    trace = {
        "ingestion": "pass",
        "chunk_selection": "pass",
        "chunk_vote": {"status": "fail", "reason": "vote_lost"},
    }
    first, reason, _detail, missing, _parsed, _emitted = find_first_divergence(trace, matched=False)
    assert first == STAGE_INSUFFICIENT_TRACE
    assert reason == "missing_stage_trace"
    assert "model_proposal" in missing


def test_find_first_divergence_returns_insufficient_trace_when_all_pass_but_unmatched() -> None:
    trace = {stage: "pass" for stage in FUNNEL_STAGES}
    first, reason, _detail, missing, _parsed, _emitted = find_first_divergence(trace, matched=False)
    assert first == STAGE_INSUFFICIENT_TRACE
    assert reason == "all_stages_passed_but_unmatched"
    assert missing == ()


def test_find_first_divergence_matched_with_complete_trace_has_no_divergence() -> None:
    trace = {stage: "pass" for stage in FUNNEL_STAGES}
    first, reason, _detail, missing, _parsed, _emitted = find_first_divergence(trace, matched=True)
    assert first is None
    assert reason == ""
    assert missing == ()


def test_find_first_divergence_matched_with_missing_stage_flags_insufficient_trace() -> None:
    trace = {"ingestion": "pass"}
    first, reason, _detail, missing, _parsed, _emitted = find_first_divergence(trace, matched=True)
    assert first == STAGE_INSUFFICIENT_TRACE
    assert reason == "matched_with_incomplete_trace"
    assert len(missing) == len(FUNNEL_STAGES) - 1


def test_find_first_divergence_prefers_first_fail_in_stage_order() -> None:
    trace: dict[str, object] = {stage: "pass" for stage in FUNNEL_STAGES}
    trace["source_rank_elimination"] = {"status": "fail", "reason": "adr0092"}
    trace["typing"] = {"status": "fail", "reason": "wrong_type"}
    first, reason, _detail, _missing, _parsed, _emitted = find_first_divergence(trace, matched=False)
    assert first == "source_rank_elimination"
    assert reason == "adr0092"


# ── Distinct names vs occurrences & historical-pattern synthetic fixture ──────


def test_synthetic_fixture_separates_distinct_names_from_occurrences() -> None:
    result = run_diagnostics()
    assert result.dataset_version == DEFAULT_SYNTHETIC_DATASET_VERSION
    assert result.evaluator_version == EVALUATOR_VERSION
    assert result.real_llm_executed is False
    assert "ADR-0060" in result.adr_0060_note

    agg = result.aggregate
    # 6 distinct expected names repeated across 2 document versions = 12 occurrences.
    assert agg.expected_distinct_names == 6
    assert agg.expected_occurrences == 12
    assert agg.matched_occurrences == 3
    assert agg.matched_distinct_names == 2
    assert agg.unmatched_expected_occurrences == 9
    assert agg.predicted_occurrences == 11
    assert agg.unmatched_predicted_occurrences == 8
    assert agg.occurrence_precision == pytest.approx(3 / 11, abs=1e-4)
    assert agg.occurrence_recall == pytest.approx(3 / 12, abs=1e-4)

    assert len(result.per_report) == 2
    assert all(rep.expected == 6 and rep.expected_distinct_names == 6 for rep in result.per_report)


def test_synthetic_fixture_covers_retyping_and_all_unmatched_categories() -> None:
    result = run_diagnostics()

    emitted_types = {obs.emitted_type for obs in result.retyping_observations}
    assert "malware" in emitted_types
    assert "threat-actor" in emitted_types

    for category in UNMATCHED_CATEGORIES:
        assert result.unmatched_category_counts[category] == 1, f"expected 1 for {category}"

    for stage in ("chunk_vote", "source_rank_elimination", "typing", "merge", "filtering", "stix_build"):
        assert result.stage_drop_counts[stage] >= 1
    assert result.stage_drop_counts[STAGE_INSUFFICIENT_TRACE] == 1
    assert set(result.stage_drop_counts) == set(ALL_OUTCOME_STAGES)

    # Actor/activity type separation (#977 / #1372).
    assert result.expected_type_breakdown.campaign == 12
    assert result.predicted_type_breakdown.campaign == 9
    assert result.predicted_type_breakdown.intrusion_set == 1
    assert result.predicted_type_breakdown.threat_actor == 1


@pytest.mark.parametrize(
    ("prediction", "expected_category"),
    [
        ({"name": "A", "is_alias_of": "B"}, "alias"),
        ({"name": "A", "expected_type": "campaign", "predicted_type": "threat-actor"}, "wrong_type"),
        ({"name": "A", "annotation_gap": True}, "annotation_gap_933"),
        ({"name": "A", "has_evidence": False}, "no_evidence"),
        ({"name": "A", "is_publication_title": True}, "publication_title_false_positive"),
        ({"name": "A", "cited_only": True}, "cited_only_952"),
        ({"name": "A", "has_evidence": True, "cited_only": False}, "other"),
        ({"name": "A", "trace_complete": False}, "insufficient_trace"),
        ({"name": "A"}, "insufficient_trace"),
        ({"name": "A", "category": "wrong_type", "reason": "explicit"}, "wrong_type"),
    ],
)
def test_classify_unmatched_prediction_all_categories(prediction: dict[str, object], expected_category: str) -> None:
    category, reason = classify_unmatched_prediction(prediction)
    assert category == expected_category
    assert reason


def test_classify_unmatched_prediction_rejects_unknown_category() -> None:
    with pytest.raises(ValueError, match="Unknown unmatched prediction category"):
        classify_unmatched_prediction({"name": "A", "category": "not_a_category"})


# ── Multi-campaign review & rebuild parity ────────────────────────────────────


def test_synthetic_review_rebuild_parity_covers_same_and_different_passages() -> None:
    result = run_diagnostics()
    modes = {case.passage_mode: case for case in result.review_rebuild_parity}
    assert set(modes) == {"same_passage", "different_passages"}
    for case in modes.values():
        assert case.before_campaign_count == 2
        assert case.after_campaign_count == 2
        assert case.campaign_names_preserved is True
        assert case.quotes_preserved is True
        assert case.relations_preserved is True
        assert case.rejections_preserved is True
        assert case.legacy_campaign_name_preserved is True
        assert case.parity_ok is True
        assert case.regressions == ()


@pytest.mark.parametrize("passage_mode", ["same_passage", "different_passages"])
def test_review_rebuild_detects_dropped_secondary_campaign(passage_mode: str) -> None:
    passage_b = "p-01" if passage_mode == "same_passage" else "p-02"
    case = {
        "case_id": f"drop_secondary_{passage_mode}",
        "passage_mode": passage_mode,
        "before": {
            "legacy_campaign_name": "Campaign Alpha",
            "rejections": ["noise-1"],
            "campaigns": [
                {
                    "name": "Campaign Alpha",
                    "passage_id": "p-01",
                    "legacy_campaign_name": "Campaign Alpha",
                    "quotes": ["Alpha quote."],
                    "relations": [["Campaign Alpha", "uses", "Loader X"]],
                    "rejected": False,
                },
                {
                    "name": "Campaign Beta",
                    "passage_id": passage_b,
                    "legacy_campaign_name": "Campaign Beta",
                    "quotes": ["Beta quote."],
                    "relations": [["Campaign Beta", "targets", "Finance"]],
                    "rejected": False,
                },
            ],
        },
        "after": {
            "legacy_campaign_name": "Campaign Alpha",
            "rejections": ["noise-1"],
            "campaigns": [
                {
                    "name": "Campaign Alpha",
                    "passage_id": "p-01",
                    "legacy_campaign_name": "Campaign Alpha",
                    "quotes": ["Alpha quote."],
                    "relations": [["Campaign Alpha", "uses", "Loader X"]],
                    "rejected": False,
                },
            ],
        },
    }
    res = compare_campaign_review_rebuild(case)
    assert res.parity_ok is False
    assert res.campaign_names_preserved is False
    assert res.diffs["dropped_campaigns"] == ["campaign beta"]
    assert any(r.startswith("dropped_secondary_campaign:") for r in res.regressions)


def test_review_rebuild_detects_quote_relation_rejection_and_legacy_name_drift() -> None:
    case = {
        "case_id": "all_drifts",
        "passage_mode": "same_passage",
        "before": {
            "legacy_campaign_name": "Campaign One",
            "rejections": ["ref-only"],
            "campaigns": [
                {
                    "name": "Campaign One",
                    "passage_id": "p-1",
                    "legacy_campaign_name": "Campaign One",
                    "quotes": ["Quote A"],
                    "relations": [["Campaign One", "uses", "Tool A"]],
                    "rejected": False,
                },
                {
                    "name": "Campaign Two",
                    "passage_id": "p-1",
                    "legacy_campaign_name": "Campaign Two",
                    "quotes": ["Quote B"],
                    "relations": [["Campaign Two", "targets", "Gov"]],
                    "rejected": True,
                },
            ],
        },
        "after": {
            "legacy_campaign_name": "Campaign Renamed",
            "rejections": [],
            "campaigns": [
                {
                    "name": "Campaign One",
                    "passage_id": "p-1",
                    "legacy_campaign_name": "Campaign Renamed",
                    "quotes": ["Quote A edited"],
                    "relations": [["Campaign One", "uses", "Tool B"]],
                    "rejected": False,
                },
                {
                    "name": "Campaign Two",
                    "passage_id": "p-1",
                    "legacy_campaign_name": "Campaign Two",
                    "quotes": ["Quote B"],
                    "relations": [["Campaign Two", "targets", "Gov"]],
                    "rejected": False,
                },
            ],
        },
    }
    res = compare_campaign_review_rebuild(case)
    assert res.parity_ok is False
    assert res.campaign_names_preserved is True
    assert res.quotes_preserved is False
    assert res.relations_preserved is False
    assert res.rejections_preserved is False
    assert res.legacy_campaign_name_preserved is False
    assert set(res.regressions) == {
        "quote_parity_drift",
        "relation_parity_drift",
        "rejection_parity_drift",
        "legacy_campaign_name_drift",
    }


def test_review_rebuild_validates_passage_mode_constraints() -> None:
    bad_same = {
        "case_id": "bad_same",
        "passage_mode": "same_passage",
        "before": {
            "campaigns": [
                {"name": "C1", "passage_id": "p-1"},
                {"name": "C2", "passage_id": "p-2"},
            ],
        },
        "after": {"campaigns": []},
    }
    with pytest.raises(ValueError, match="multiple passage IDs"):
        compare_campaign_review_rebuild(bad_same)

    bad_diff = {
        "case_id": "bad_diff",
        "passage_mode": "different_passages",
        "before": {
            "campaigns": [
                {"name": "C1", "passage_id": "p-1"},
                {"name": "C2", "passage_id": "p-1"},
            ],
        },
        "after": {"campaigns": []},
    }
    with pytest.raises(ValueError, match="fewer than 2 distinct passage IDs"):
        compare_campaign_review_rebuild(bad_diff)


# ── Serialization, Markdown rendering & CLI ───────────────────────────────────


def test_to_dict_and_markdown_report_contain_key_sections() -> None:
    result = run_diagnostics()
    data = result.to_dict()
    assert data["real_llm_executed"] is False
    assert data["dataset_version"] == DEFAULT_SYNTHETIC_DATASET_VERSION
    assert data["evaluator_version"] == EVALUATOR_VERSION
    assert data["aggregate"]["expected_distinct_names"] == 6
    assert data["aggregate"]["expected_occurrences"] == 12
    assert json.loads(json.dumps(data)) == data

    md = render_markdown_report(result)
    assert md.startswith("# Campaign F1 Funnel Diagnostics (#1366)")
    assert "Per-document occurrences" in md
    assert "Distinct campaign names" in md
    assert "intrusion-set" in md
    assert "threat-actor" in md
    assert "same_passage_two_campaigns" in md
    assert "different_passages_two_campaigns" in md
    assert "ADR-0060" in md


def test_cli_help_default_json_and_outputs(tmp_path: Path) -> None:
    help_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_run.returncode == 0
    assert "--input" in help_run.stdout
    assert "--out-json" in help_run.stdout
    assert "--out-md" in help_run.stdout

    default_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_run.returncode == 0
    assert "# Campaign F1 Funnel Diagnostics (#1366)" in default_run.stdout

    out_json = tmp_path / "diag.json"
    out_md = tmp_path / "diag.md"
    json_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--json", "--out-json", str(out_json), "--out-md", str(out_md)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_run.returncode == 0
    parsed = json.loads(json_run.stdout)
    assert parsed["real_llm_executed"] is False
    assert parsed["aggregate"]["expected_occurrences"] == 12
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    assert out_md.read_text(encoding="utf-8").startswith("# Campaign F1 Funnel Diagnostics (#1366)")


def test_cli_accepts_archived_input_and_rejects_invalid_input(tmp_path: Path) -> None:
    payload = build_synthetic_campaign_fixtures()
    payload["dataset_version"] = "archived-1377-sample"
    payload["source"] = "archived_trace_input"
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps(payload), encoding="utf-8")

    ok_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(valid_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_run.returncode == 0
    parsed = json.loads(ok_run.stdout)
    assert parsed["dataset_version"] == "archived-1377-sample"
    assert parsed["source"] == "archived_trace_input"

    bad_path = tmp_path / "bad.json"
    bad_path.write_text("[]", encoding="utf-8")
    bad_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_run.returncode != 0
    assert "error:" in bad_run.stderr

    missing_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_run.returncode != 0
    assert "error:" in missing_run.stderr


def test_analyze_campaign_diagnostics_rejects_empty_reports() -> None:
    with pytest.raises(ValueError, match="at least one report"):
        analyze_campaign_diagnostics({"dataset_version": "empty", "reports": []})
