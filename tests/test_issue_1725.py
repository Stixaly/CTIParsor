# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the offline event-grouping evaluation harness (#1725)."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.event_grouping_eval import (
    ABLATIONS,
    ARMS,
    BOUNDARY_MODES,
    DEFAULT_SYNTHETIC_DATASET_VERSION,
    EVALUATOR_VERSION,
    SCHEMA_VERSION,
    EventOccurrence,
    PartialDateInterval,
    bootstrap_family_ci,
    build_synthetic_event_fixtures,
    compare_partial_intervals,
    evaluate_event_grouping,
    load_event_eval_input,
    make_f1,
    make_ratio,
    match_events_one_to_one,
    project_event_to_links,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_event_grouping.py"


def _subset_payload(doc_id: str) -> dict:
    payload = build_synthetic_event_fixtures()
    payload["documents"] = [doc for doc in payload["documents"] if doc["doc_id"] == doc_id]
    assert len(payload["documents"]) == 1
    return payload


# ── Synthetic fixture invariants across arms & boundaries ────────────────────


def test_synthetic_fixture_metadata_and_slice_grid() -> None:
    result = evaluate_event_grouping()

    assert result.schema_version == SCHEMA_VERSION
    assert result.evaluator_version == EVALUATOR_VERSION
    assert result.dataset_version == DEFAULT_SYNTHETIC_DATASET_VERSION
    assert result.source == "synthetic_offline_fixture"
    assert result.real_llm_executed is False
    assert result.n_documents == 4
    assert result.n_families == 4
    assert len(result.slices) == len(ARMS) * len(BOUNDARY_MODES) * len(ABLATIONS)
    assert len(result.family_bootstrap_cis) == 4
    for ci in result.family_bootstrap_cis:
        assert ci.seed == 13
        assert ci.n_resamples == 10000
        assert ci.status == "ok"


def test_fr_two_events_zero_cross_link_for_event_grouped_roles() -> None:
    payload = _subset_payload("syn-fr-two-events")
    result = evaluate_event_grouping(payload)

    # Event-grouped roles achieves zero A -> D cross-link under both boundary modes.
    for boundary in BOUNDARY_MODES:
        grouped = result.get_slice("event_grouped_roles", boundary, "full")
        assert grouped.cross_event_link_count == 0
        assert grouped.cross_event_misattachment_rate.value == 0.0
        assert grouped.omission_rate.value == 0.0
        assert grouped.role_tuple_f1.f1 == pytest.approx(1.0)
        assert grouped.complete_event_rate.value == pytest.approx(1.0)
        assert grouped.temporal_order_accuracy.value == pytest.approx(1.0)

    # Current triples leaks A -> D cross-event misattachment under both modes.
    ct_oracle = result.get_slice("current_triples", "oracle_boundaries", "full")
    ct_pred = result.get_slice("current_triples", "predicted_boundaries", "full")
    assert ct_oracle.cross_event_link_count == 1
    assert ct_pred.cross_event_link_count == 1
    assert ct_pred.omission_rate.value == pytest.approx(0.5)

    # Oracle vs predicted boundary separation visible for enriched_triples_1406.
    et_oracle = result.get_slice("enriched_triples_1406", "oracle_boundaries", "full")
    et_pred = result.get_slice("enriched_triples_1406", "predicted_boundaries", "full")
    assert et_oracle.cross_event_link_count == 0
    assert et_pred.cross_event_link_count == 1
    assert et_oracle.role_tuple_f1.f1 == pytest.approx(1.0)
    assert et_oracle.role_tuple_f1.f1 is not None
    assert et_pred.role_tuple_f1.f1 is not None
    assert et_pred.role_tuple_f1.f1 < et_oracle.role_tuple_f1.f1


def test_ambiguous_collective_pronoun_motivated_abstention() -> None:
    payload = _subset_payload("syn-fr-ambiguous-coref")
    result = evaluate_event_grouping(payload)

    grouped = result.get_slice("event_grouped_roles", "predicted_boundaries", "full")
    assert grouped.motivated_abstention_gold == 1
    assert grouped.motivated_abstention_hits == 1
    assert grouped.complete_event_rate.value == pytest.approx(1.0)
    assert grouped.role_tuple_f1.f1 == pytest.approx(1.0)

    current = result.get_slice("current_triples", "predicted_boundaries", "full")
    assert current.motivated_abstention_hits == 0
    assert current.complete_event_rate.value == 0.0
    assert current.role_tuple_f1.fp == 1  # Guessed AlphaTeam instead of abstaining.


def test_contradiction_preserved_under_paragraph_permutation() -> None:
    forward = _subset_payload("syn-fr-contradiction")
    reversed_payload = copy.deepcopy(forward)
    doc = reversed_payload["documents"][0]
    doc["paragraphs"].reverse()
    doc["gold_events"].reverse()
    for arm in ARMS:
        for boundary in BOUNDARY_MODES:
            doc["predictions"][arm][boundary].reverse()

    res_fwd = evaluate_event_grouping(forward)
    res_rev = evaluate_event_grouping(reversed_payload)

    for arm in ARMS:
        for boundary in BOUNDARY_MODES:
            s_fwd = res_fwd.get_slice(arm, boundary, "full")
            s_rev = res_rev.get_slice(arm, boundary, "full")
            assert s_fwd.preserved_contradictions_rate.to_dict() == s_rev.preserved_contradictions_rate.to_dict()
            assert s_fwd.temporal_order_accuracy.to_dict() == s_rev.temporal_order_accuracy.to_dict()
            assert s_fwd.role_tuple_f1.to_dict() == s_rev.role_tuple_f1.to_dict()
            assert s_fwd.complete_event_rate.to_dict() == s_rev.complete_event_rate.to_dict()

    assert (
        res_fwd.get_slice("current_triples", "predicted_boundaries", "full").preserved_contradictions_rate.value
        == 0.0
    )
    assert (
        res_fwd.get_slice("enriched_triples_1406", "predicted_boundaries", "full").preserved_contradictions_rate.value
        == pytest.approx(1.0)
    )
    assert (
        res_fwd.get_slice("event_grouped_roles", "predicted_boundaries", "full").preserved_contradictions_rate.value
        == pytest.approx(1.0)
    )


def test_en_single_event_control_witness() -> None:
    payload = _subset_payload("syn-en-single-event")
    result = evaluate_event_grouping(payload)

    grouped = result.get_slice("event_grouped_roles", "predicted_boundaries", "full")
    assert grouped.omission_rate.value == 0.0
    assert grouped.complete_event_rate.value == pytest.approx(1.0)
    assert grouped.role_tuple_f1.f1 == pytest.approx(1.0)
    assert grouped.temporal_order_accuracy.status == "not_measurable"
    assert grouped.temporal_order_accuracy.value is None


# ── Partial dates, ordering, and zero-denominator handling ───────────────────


def test_partial_month_dates_never_fabricated_and_ordering_is_strict() -> None:
    may = PartialDateInterval(start_period="2026-05", end_period="2026-05", precision="month")
    june = PartialDateInterval(start_period="2026-06", end_period="2026-06", precision="month")
    year_2026 = PartialDateInterval(start_period="2026", end_period="2026", precision="year")
    unknown = PartialDateInterval(precision="unknown")

    assert may.start_period == "2026-05"
    assert may.end_period == "2026-05"
    assert compare_partial_intervals(may, june) == "before"
    assert compare_partial_intervals(june, may) == "after"
    # Overlapping and unknown intervals are unorderable (None).
    assert compare_partial_intervals(may, may) is None
    assert compare_partial_intervals(may, year_2026) is None
    assert compare_partial_intervals(may, unknown) is None

    with pytest.raises(ValueError, match="YYYY-MM"):
        PartialDateInterval(start_period="2026-05-01", end_period="2026-05-01", precision="month")
    with pytest.raises(ValueError, match="unknown"):
        PartialDateInterval(start_period="2026-05", precision="unknown")


def test_unorderable_pairs_excluded_from_temporal_denominator() -> None:
    payload = {
        "documents": [
            {
                "doc_id": "overlap-doc",
                "family_id": "fam-overlap",
                "gold_events": [
                    {
                        "event_id": "g1",
                        "roles": {"actor": "A", "target": "B"},
                        "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                        "anchor_text": "May event A against B.",
                        "paragraph_id": "p1",
                    },
                    {
                        "event_id": "g2",
                        "roles": {"actor": "C", "target": "D"},
                        "temporal": {"start_period": "2026", "end_period": "2026", "precision": "year"},
                        "anchor_text": "2026 event C against D.",
                        "paragraph_id": "p2",
                    },
                    {
                        "event_id": "g3",
                        "roles": {"actor": "E", "target": "F"},
                        "temporal": {"precision": "unknown"},
                        "anchor_text": "Undated event E against F.",
                        "paragraph_id": "p3",
                    },
                ],
                "predictions": {
                    "event_grouped_roles": {
                        "predicted_boundaries": [
                            {
                                "event_id": "p1",
                                "roles": {"actor": "A", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "anchor_text": "May event A against B.",
                                "paragraph_id": "p1",
                            },
                        ],
                    },
                },
            },
        ],
    }
    res = evaluate_event_grouping(payload)
    s = res.get_slice("event_grouped_roles", "predicted_boundaries", "full")
    assert s.excluded_unorderable_pairs == 3
    assert s.temporal_order_accuracy.status == "not_measurable"
    assert s.temporal_order_accuracy.value is None


def test_zero_denominator_helpers_and_empty_bootstrap() -> None:
    ratio = make_ratio(0, 0)
    assert ratio.value is None
    assert ratio.status == "not_measurable"

    f1 = make_f1(0, 0, 0)
    assert f1.f1 is None
    assert f1.precision is None
    assert f1.recall is None
    assert f1.status == "not_measurable"

    ci = bootstrap_family_ci([], comparison="a - b", metric="f1")
    assert ci.mean_delta is None
    assert ci.status == "not_measurable"


# ── Ablations, matching, and projection-loss logging ─────────────────────────


def test_ablations_degrade_targeted_signals() -> None:
    result = evaluate_event_grouping()

    full = result.get_slice("event_grouped_roles", "predicted_boundaries", "full")
    no_time = result.get_slice("event_grouped_roles", "predicted_boundaries", "no_time")
    no_ext = result.get_slice("event_grouped_roles", "predicted_boundaries", "no_extended_context")
    no_coref = result.get_slice("event_grouped_roles", "predicted_boundaries", "no_coreference")

    assert full.temporal_order_accuracy.value == pytest.approx(1.0)
    assert no_time.temporal_order_accuracy.value == 0.0
    assert no_time.preserved_contradictions_rate.value == 0.0

    # Dropping extended-context occurrence causes an omission on the June negation.
    assert no_ext.unmatched_gold_fn_count > full.unmatched_gold_fn_count
    assert no_ext.preserved_contradictions_rate.value == 0.0

    # Coreference ablation still runs cleanly and marks abstention reason.
    assert no_coref.motivated_abstention_hits == 1


def test_one_to_one_matching_without_triggers_counts_fp_and_fn() -> None:
    gold = [
        EventOccurrence(
            event_id="g1",
            trigger="emploie",
            actor="A",
            instrument="X",
            target="B",
            anchor_text="A emploie X contre B.",
            paragraph_id="p1",
        ),
        EventOccurrence(
            event_id="g2",
            trigger="cible",
            actor="C",
            target="D",
            anchor_text="C cible D.",
            paragraph_id="p2",
        ),
    ]
    preds = [
        EventOccurrence(
            event_id="p1",
            trigger="",  # Triple arm omits trigger completely.
            actor="A",
            instrument="X",
            target="B",
            anchor_text="A emploie X contre B.",
            paragraph_id="p1",
        ),
        EventOccurrence(
            event_id="p_spurious",
            trigger="",
            actor="UnrelatedActor",
            target="UnrelatedTarget",
            anchor_text="Completely unrelated sentence.",
            paragraph_id="p9",
        ),
    ]
    matches, unmatched_gold, unmatched_pred = match_events_one_to_one(gold, preds)
    assert [(g, p) for g, p, _s in matches] == [(0, 0)]
    assert unmatched_gold == [1]
    assert unmatched_pred == [1]


def test_projection_loss_logging_records_all_lost_properties() -> None:
    # Affirmed multi-link event with partial month date and one unquoted role.
    ev_multi = EventOccurrence(
        event_id="e-multi",
        trigger="deployed",
        action="use",
        actor="CobaltGroup",
        instrument="ToolX",
        target="TargetB",
        location="France",
        start_period="2026-05",
        end_period="2026-05",
        precision="month",
        polarity="affirmed",
        modality="asserted",
        role_quotes=(("actor", "CobaltGroup deployed"), ("instrument", "ToolX"), ("target", "TargetB")),
    )
    proj_multi = project_event_to_links(ev_multi)
    loss_types = {loss.loss_type for loss in proj_multi.losses}
    assert "lost_partial_date_precision" in loss_types
    assert "lost_shared_event_grouping" in loss_types
    assert "lost_unjustified_role_link" in loss_types
    assert "lost_unpaired_role" in loss_types
    assert len(proj_multi.links) == 2

    # Denied dated occurrence logs lost_denied_temporal_link and emits no positive STIX links.
    ev_denied = EventOccurrence(
        event_id="e-denied",
        actor="A",
        instrument="X",
        start_period="2026-06",
        end_period="2026-06",
        precision="month",
        polarity="denied",
        modality="asserted",
    )
    proj_denied = project_event_to_links(ev_denied)
    assert proj_denied.links == ()
    assert {loss.loss_type for loss in proj_denied.losses} == {
        "lost_partial_date_precision",
        "lost_denied_temporal_link",
    }

    # Hypothetical occurrence logs lost_non_asserted_modality.
    ev_hyp = EventOccurrence(
        event_id="e-hyp",
        actor="A",
        target="B",
        modality="hypothetical",
    )
    proj_hyp = project_event_to_links(ev_hyp)
    assert proj_hyp.links == ()
    assert {loss.loss_type for loss in proj_hyp.losses} == {"lost_non_asserted_modality"}

    # Abstained occurrence logs lost_abstention_context.
    ev_abs = EventOccurrence(
        event_id="e-abs",
        instrument="X",
        target="BanqueSud",
        verdict="abstained",
        abstention_reason="ambiguous_collective_antecedent",
    )
    proj_abs = project_event_to_links(ev_abs)
    assert proj_abs.links == ()
    assert {loss.loss_type for loss in proj_abs.losses} == {"lost_abstention_context"}


def test_pre_vs_post_projection_f1_reflects_dropped_denied_link() -> None:
    result = evaluate_event_grouping(_subset_payload("syn-fr-contradiction"))
    grouped = result.get_slice("event_grouped_roles", "predicted_boundaries", "full")
    assert grouped.pre_projection_relation_f1.f1 == pytest.approx(1.0)
    assert grouped.pre_projection_relation_f1.f1 is not None
    assert grouped.post_projection_relation_f1.f1 is not None
    assert grouped.post_projection_relation_f1.f1 < grouped.pre_projection_relation_f1.f1
    assert grouped.projection_loss_counts["lost_denied_temporal_link"] == 1
    assert grouped.projection_loss_counts["lost_partial_date_precision"] == 2
    assert grouped.projection_loss_counts["lost_shared_event_grouping"] == 1


# ── Serialization, Markdown rendering, and CLI ───────────────────────────────


def test_json_and_markdown_rendering_round_trip(tmp_path: Path) -> None:
    result = evaluate_event_grouping()
    data = result.to_dict()
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["real_llm_executed"] is False
    md = render_markdown_report(result)
    assert "# Event Grouping vs Enriched Triples Evaluation Report (#1725)" in md
    assert "current_triples" in md
    assert "enriched_triples_1406" in md
    assert "event_grouped_roles" in md
    assert "oracle_boundaries" in md
    assert "predicted_boundaries" in md
    assert "not_measurable" in md or "0.0000" in md

    in_file = tmp_path / "frozen.json"
    in_file.write_text(json.dumps(build_synthetic_event_fixtures()), encoding="utf-8")
    loaded = load_event_eval_input(in_file)
    assert loaded["documents"][0]["doc_id"] == "syn-fr-two-events"


def test_cli_help_default_json_outputs_and_invalid_input(tmp_path: Path) -> None:
    proc_help = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_help.returncode == 0
    assert "--input" in proc_help.stdout
    assert "--out-json" in proc_help.stdout
    assert "--out-md" in proc_help.stdout

    proc_default = subprocess.run(
        [sys.executable, str(CLI_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_default.returncode == 0
    assert "# Event Grouping vs Enriched Triples Evaluation Report (#1725)" in proc_default.stdout

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    proc_json = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--json", "--out-json", str(out_json), "--out-md", str(out_md)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_json.returncode == 0
    parsed = json.loads(proc_json.stdout)
    assert parsed["schema_version"] == SCHEMA_VERSION
    assert parsed["real_llm_executed"] is False
    assert out_json.exists()
    assert out_md.exists()
    assert json.loads(out_json.read_text(encoding="utf-8"))["n_documents"] == 4

    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"documents": []}', encoding="utf-8")
    proc_bad = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
    assert "error:" in proc_bad.stderr
