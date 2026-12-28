# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the standalone offline external STIX evidence verifier (#1425)."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest

from evaluation import external_evidence_verifier as eev
from scripts import verify_stix_relation_evidence as cli

ROOT = Path(__file__).resolve().parent.parent


def _base_objects() -> tuple[dict, dict, dict]:
    """Return minimal synthetic actor, malware, and sector STIX objects."""
    actor = {
        "type": "intrusion-set",
        "spec_version": "2.1",
        "id": "intrusion-set--00000000-0000-4000-8000-000000000001",
        "name": "Actor-One",
        "aliases": ["OneGroup"],
    }
    malware = {
        "type": "malware",
        "spec_version": "2.1",
        "id": "malware--00000000-0000-4000-8000-000000000002",
        "name": "BeaconMock",
        "is_family": True,
    }
    actor_two = {
        "type": "intrusion-set",
        "spec_version": "2.1",
        "id": "intrusion-set--00000000-0000-4000-8000-000000000003",
        "name": "Actor-Two",
    }
    return actor, malware, actor_two


def test_module_is_pure_stdlib_and_has_no_error_classes() -> None:
    """Ensure verifier uses stdlib only and defines no top-level *Error/*Exception classes."""
    source_path = ROOT / "evaluation" / "external_evidence_verifier.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            assert not node.name.endswith(("Error", "Exception"))
        if isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(("pipeline", "api"))
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(("pipeline", "api"))


def test_all_public_symbols_have_docstrings() -> None:
    """Verify every module, public class, method, and function has a docstring."""
    for rel in (
        "evaluation/external_evidence_verifier.py",
        "scripts/verify_stix_relation_evidence.py",
    ):
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        assert ast.get_docstring(tree), f"Missing module docstring in {rel}"
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not node.name.startswith("_"):
                    assert ast.get_docstring(node), f"Missing docstring on {rel}:{node.name}"
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                assert ast.get_docstring(node), f"Missing class docstring on {rel}:{node.name}"
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                        not child.name.startswith("_") or child.name == "__post_init__"
                    ):
                        assert ast.get_docstring(child), (
                            f"Missing docstring on {rel}:{node.name}.{child.name}"
                        )


def test_synthetic_eval_progressive_modes_and_invariants() -> None:
    """Check metrics progression and mechanical-vs-analyst separation across all 3 modes."""
    result = eev.evaluate_external_evidence()
    assert result.mechanical_pass_not_analyst_validation is True
    assert result.modes == eev.VERIFICATION_MODES

    by_mode = {metric.mode: metric for metric in result.mode_metrics}
    m_only = by_mode[eev.MODE_BUNDLE_ONLY]
    m_src = by_mode[eev.MODE_BUNDLE_PLUS_SOURCE]
    m_norm = by_mode[eev.MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP]

    # Bundle-only cannot locate quotes, yet still detects refs, premise gaps, and TLP:RED.
    assert m_only.citation_presence_any_count == 0
    assert m_only.outcome_counts[eev.OUTCOME_SOURCE_ABSENT] == 10
    assert m_only.outcome_counts[eev.OUTCOME_BROKEN_REFERENCE] == 1
    assert m_only.outcome_counts[eev.OUTCOME_MISSING_PREMISE] == 1
    assert m_only.outcome_counts[eev.OUTCOME_SOURCE_RESTRICTED_TLP] == 1
    assert m_only.order_invariant is True

    # Adding source enables exact, ambiguity, polarity, and endpoint checks.
    assert m_src.outcome_counts[eev.OUTCOME_EVIDENCE_FOUND_EXACT] == 5
    assert m_src.outcome_counts[eev.OUTCOME_AMBIGUOUS_PASSAGE] == 1
    assert m_src.outcome_counts[eev.OUTCOME_POLARITY_MISMATCH] == 1
    assert m_src.outcome_counts[eev.OUTCOME_ENDPOINT_MISMATCH] == 2
    assert m_src.outcome_counts[eev.OUTCOME_SOURCE_ABSENT] == 1
    assert m_src.dedup_duplicates_collapsed == 1
    assert m_src.dedup_evidence_precision == 1.0
    assert m_src.dedup_evidence_recall == 0.8889

    # Normalized text + offset map recovers the PDF ligature/line-break quote.
    assert m_norm.outcome_counts[eev.OUTCOME_EVIDENCE_FOUND_TOLERANT] == 1
    assert m_norm.outcome_counts[eev.OUTCOME_SOURCE_ABSENT] == 0
    assert m_norm.dedup_evidence_precision == 1.0
    assert m_norm.dedup_evidence_recall == 1.0
    assert m_norm.dedup_evidence_f1 == 1.0
    assert m_norm.outcome_accuracy == 1.0
    assert m_norm.completeness_rate == 1.0
    assert m_norm.attribution_accuracy == 1.0
    assert m_norm.source_binding_accuracy == 1.0

    # A located quote NEVER self-promotes to analyst-validated 'supported'.
    for metric in result.mode_metrics:
        assert metric.support_label_counts[eev.SUPPORT_SUPPORTED] == 0
        assert metric.unredacted_restricted_leaks == 0
        assert metric.redacted_restricted_count == 1
        assert metric.order_invariant is True

    # Ensure every single restricted report omits the secret sentinel completely.
    serialized = json.dumps(result.to_dict())
    assert "RESTRICTED-SECRET-TOKEN" not in serialized
    assert "RESTRICTED-SECRET-TOKEN" not in eev.render_eval_markdown(result)


def test_exact_and_tolerant_localization_and_offset_map() -> None:
    """Confirm tolerant matching handles ligatures, quotes, dashes, links, and offset maps."""
    actor, malware, _ = _base_objects()
    rel_id = "relationship--10000000-0000-4000-8000-000000000001"
    norm_text = (
        "Intro. [Actor-One](/actors/one) uses \u201cBeaconMock\u201d \u2013 "
        "to ex\ufb01ltrate con\u2011\nfidential records."
    )
    quote = 'Actor-One uses "BeaconMock" - to exfiltrate confidential records.'
    bundle = {
        "type": "bundle",
        "id": "bundle--10000000-0000-4000-8000-000000000000",
        "objects": [
            actor,
            malware,
            {
                "type": "relationship",
                "id": rel_id,
                "relationship_type": "uses",
                "source_ref": actor["id"],
                "target_ref": malware["id"],
                "x_evidence_text": quote,
                "x_assertion_polarity": "affirmed",
            },
        ],
    }
    omap = (
        eev.OffsetMapEntry(
            norm_start=7,
            norm_end=len(norm_text),
            orig_start=200,
            orig_end=280,
            page=4,
            section="Malware Analysis",
            table_id="tbl-1",
            row=1,
            col=2,
            cell_id="tbl-1:r1c2",
        ),
    )
    report = eev.verify_bundle_relations(
        bundle,
        mode=eev.MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP,
        source_text=norm_text,
        offset_map=omap,
    )
    res = report.results[0]
    assert res.outcome == eev.OUTCOME_EVIDENCE_FOUND_TOLERANT
    assert res.evidence_match_kind == "tolerant"
    assert res.mechanical_pass_not_analyst_validation is True
    assert res.support_label == eev.SUPPORT_UNKNOWN
    loc = res.candidate_locations[0]
    assert loc.offset_map_recovered is True
    assert loc.orig_start == 200
    assert loc.orig_end == 280
    assert loc.page == 4
    assert loc.cell_id == "tbl-1:r1c2"


def test_polarity_mismatch_both_directions() -> None:
    """Detect denied-vs-affirmed and affirmed-vs-negated mismatches."""
    actor, malware, _ = _base_objects()
    bundle = {
        "type": "bundle",
        "id": "bundle--20000000-0000-4000-8000-000000000000",
        "objects": [
            actor,
            malware,
            {
                "type": "relationship",
                "id": "relationship--20000000-0000-4000-8000-000000000001",
                "relationship_type": "uses",
                "source_ref": actor["id"],
                "target_ref": malware["id"],
                "x_assertion_polarity": "denied",
                "x_evidence_text": "Actor-One uses BeaconMock to persist on servers.",
            },
            {
                "type": "relationship",
                "id": "relationship--20000000-0000-4000-8000-000000000002",
                "relationship_type": "uses",
                "source_ref": actor["id"],
                "target_ref": malware["id"],
                "x_assertion_polarity": "affirmed",
                "x_evidence_text": "Actor-One did not use BeaconMock in this intrusion.",
            },
        ],
    }
    source = (
        "Actor-One uses BeaconMock to persist on servers.\n\n"
        "Actor-One did not use BeaconMock in this intrusion."
    )
    report = eev.verify_bundle_relations(
        bundle, mode=eev.MODE_BUNDLE_PLUS_SOURCE, source_text=source
    )
    assert [r.outcome for r in report.results] == [
        eev.OUTCOME_POLARITY_MISMATCH,
        eev.OUTCOME_POLARITY_MISMATCH,
    ]
    assert report.results[0].detected_quote_polarity == "affirmed"
    assert report.results[1].detected_quote_polarity == "denied"
    assert all(r.support_label == eev.SUPPORT_CONTRADICTED for r in report.results)


def test_premise_dag_cycle_and_valid_chain() -> None:
    """Detect premise cycles and accept valid multi-hop acyclic inference DAGs."""
    actor, malware, actor_two = _base_objects()
    prem_a = "relationship--30000000-0000-4000-8000-000000000001"
    prem_b = "relationship--30000000-0000-4000-8000-000000000002"
    cyc_a = "relationship--30000000-0000-4000-8000-000000000003"
    cyc_b = "relationship--30000000-0000-4000-8000-000000000004"
    bundle = {
        "type": "bundle",
        "id": "bundle--30000000-0000-4000-8000-000000000000",
        "objects": [
            actor,
            actor_two,
            malware,
            {
                "type": "relationship",
                "id": prem_a,
                "relationship_type": "uses",
                "source_ref": actor["id"],
                "target_ref": malware["id"],
                "x_evidence_text": "Actor-One uses BeaconMock across multiple campaigns.",
            },
            {
                "type": "relationship",
                "id": prem_b,
                "relationship_type": "uses",
                "source_ref": actor_two["id"],
                "target_ref": malware["id"],
                "x_inferred_from": [prem_a],
                "x_evidence_text": "Actor-Two uses BeaconMock across multiple campaigns.",
            },
            {
                "type": "relationship",
                "id": cyc_a,
                "relationship_type": "related-to",
                "source_ref": actor["id"],
                "target_ref": actor_two["id"],
                "x_inferred_from": [cyc_b],
            },
            {
                "type": "relationship",
                "id": cyc_b,
                "relationship_type": "related-to",
                "source_ref": actor_two["id"],
                "target_ref": actor["id"],
                "x_inferred_from": [cyc_a],
            },
        ],
    }
    report = eev.verify_bundle_relations(bundle, mode=eev.MODE_BUNDLE_ONLY)
    by_id = {r.relationship_id: r for r in report.results}
    assert by_id[prem_b].premise_check.dag_valid is True
    assert by_id[prem_b].premise_check.max_depth == 1
    assert by_id[cyc_a].premise_check.cycle_detected is True
    assert by_id[cyc_a].outcome == eev.OUTCOME_MISSING_PREMISE


def test_tlp_red_custom_marking_and_short_quote_and_immutability() -> None:
    """Verify custom TLP:RED redaction, short-quote rejection, and input immutability."""
    actor, malware, _ = _base_objects()
    custom_red = {
        "type": "marking-definition",
        "id": "marking-definition--custom00-0000-4000-8000-000000000099",
        "definition_type": "tlp",
        "definition": {"tlp": "red"},
    }
    bundle = {
        "type": "bundle",
        "id": "bundle--40000000-0000-4000-8000-000000000000",
        "objects": [
            custom_red,
            actor,
            malware,
            {
                "type": "relationship",
                "id": "relationship--40000000-0000-4000-8000-000000000001",
                "relationship_type": "uses",
                "source_ref": actor["id"],
                "target_ref": malware["id"],
                "object_marking_refs": [custom_red["id"]],
                "x_evidence_text": "EYES-ONLY-SENTINEL Actor-One uses BeaconMock.",
            },
            {
                "type": "relationship",
                "id": "relationship--40000000-0000-4000-8000-000000000002",
                "relationship_type": "uses",
                "source_ref": actor["id"],
                "target_ref": malware["id"],
                "x_evidence_text": "too short",
            },
        ],
    }
    snapshot = copy.deepcopy(bundle)
    report = eev.verify_bundle_relations(
        bundle,
        mode=eev.MODE_BUNDLE_PLUS_SOURCE,
        source_text="EYES-ONLY-SENTINEL Actor-One uses BeaconMock. too short",
    )
    assert bundle == snapshot
    by_id = {r.relationship_id: r for r in report.results}
    red_res = by_id["relationship--40000000-0000-4000-8000-000000000001"]
    assert red_res.outcome == eev.OUTCOME_SOURCE_RESTRICTED_TLP
    assert red_res.excerpt_redacted is True
    assert red_res.source_text_included is False
    assert "EYES-ONLY-SENTINEL" not in json.dumps(report.to_dict())
    assert "EYES-ONLY-SENTINEL" not in eev.render_bundle_report_markdown(report)

    short_res = by_id["relationship--40000000-0000-4000-8000-000000000002"]
    assert short_res.outcome == eev.OUTCOME_SOURCE_ABSENT
    assert "quote_too_short_lt_3_words" in short_res.notes


def test_inter_reader_agreement_metrics_and_edge_cases() -> None:
    """Check raw agreement, Cohen's kappa, disjoint pairs, and constant-label edge cases."""
    result = eev.evaluate_external_evidence()
    ira = result.inter_reader_agreement
    assert ira is not None
    assert ira.scaffold_only is True
    assert ira.paired_count == 11
    assert ira.agreement_count == 9
    assert ira.raw_agreement_rate == 0.8182
    assert ira.cohens_kappa == 0.7528
    assert len(ira.disagreement_keys) == 2

    # Disjoint readers return None.
    r_a = [eev.ReaderAnnotation("a", "s1", "r1", eev.SUPPORT_SUPPORTED)]
    r_b = [eev.ReaderAnnotation("b", "s2", "r2", eev.SUPPORT_SUPPORTED)]
    assert eev.compute_inter_reader_agreement(r_a, r_b) is None

    # All-identical single label gives p_e = 1.0 so kappa is None.
    same_b = [eev.ReaderAnnotation("b", "s1", "r1", eev.SUPPORT_SUPPORTED)]
    single_ira = eev.compute_inter_reader_agreement(r_a, same_b, scaffold_only=False)
    assert single_ira is not None
    assert single_ira.raw_agreement_rate == 1.0
    assert single_ira.cohens_kappa is None
    assert single_ira.scaffold_only is False


def test_cli_synthetic_bundle_input_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Exercise CLI flags, file outputs, direct bundle auditing, and exit code 2 errors."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    code = cli.main(
        ["--json", "--seed", "1425", "--json-out", str(json_out), "--markdown-out", str(md_out)]
    )
    assert code == 0
    stdout_data = json.loads(capsys.readouterr().out)
    assert stdout_data["schema_version"] == eev.SCHEMA_VERSION
    assert json_out.is_file() and md_out.is_file()
    assert json.loads(json_out.read_text(encoding="utf-8")) == stdout_data

    # Direct --bundle + --source + --offset-map workflow.
    scenario = eev.build_synthetic_scenarios()[9]  # table_cell_localization
    bundle_path = tmp_path / "bundle.json"
    source_path = tmp_path / "norm.txt"
    omap_path = tmp_path / "omap.json"
    bundle_path.write_text(json.dumps(scenario.bundle), encoding="utf-8")
    source_path.write_text(scenario.normalized_text or "", encoding="utf-8")
    omap_path.write_text(
        json.dumps([entry.to_dict() for entry in scenario.offset_map]), encoding="utf-8"
    )
    assert (
        cli.main(
            [
                "--bundle",
                str(bundle_path),
                "--source",
                str(source_path),
                "--offset-map",
                str(omap_path),
                "--json",
            ]
        )
        == 0
    )
    direct = json.loads(capsys.readouterr().out)
    assert direct["mode"] == eev.MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP
    assert direct["results"][0]["outcome"] == eev.OUTCOME_EVIDENCE_FOUND_EXACT
    assert direct["results"][0]["candidate_locations"][0]["cell_id"] == "table-ioc-1:r2c2"

    # Custom --input evaluation suite round-trip.
    suite_path = tmp_path / "suite.json"
    suite_path.write_text(
        json.dumps(
            {
                "seed": 7,
                "scenarios": [
                    {
                        "scenario_id": "custom_1",
                        "description": "Custom suite scenario.",
                        "bundle": scenario.bundle,
                        "source_text": scenario.source_text,
                        "normalized_text": scenario.normalized_text,
                        "offset_map": [entry.to_dict() for entry in scenario.offset_map],
                        "gold_annotations": [
                            {
                                "relationship_id": g.relationship_id,
                                "expected_outcome": g.expected_outcome,
                                "expected_support_label": g.expected_support_label,
                                "expected_evidence_present": g.expected_evidence_present,
                            }
                            for g in scenario.gold_annotations
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["--input", str(suite_path), "--mode", eev.MODE_BUNDLE_PLUS_SOURCE, "--json"]) == 0
    custom = json.loads(capsys.readouterr().out)
    assert custom["seed"] == 7
    assert custom["modes"] == [eev.MODE_BUNDLE_PLUS_SOURCE]

    # Invalid CLI combinations and malformed files return exit code 2.
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    for argv in (
        ["--mode", "invalid_mode"],
        ["--bundle", str(bundle_path), "--input", str(suite_path)],
        ["--source", str(source_path)],
        ["--bundle", str(bundle_path), "--offset-map", str(omap_path)],
        ["--bundle", str(bad_json)],
        ["--bundle", str(tmp_path / "missing.json")],
    ):
        assert cli.main(argv) == 2
        capsys.readouterr()
