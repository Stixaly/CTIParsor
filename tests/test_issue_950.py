# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the offline external KB entity-linking evaluation harness (#950)."""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from evaluation.external_kb_linking_eval import (
    ENTITY_MALWARE,
    ENTITY_THREAT_ACTOR,
    ENTITY_TOOL,
    MANIFEST_ACCEPTED,
    MANIFEST_REJECTED_INVALID_CHECKSUM,
    MANIFEST_REJECTED_INVALID_ENTITY_TYPE,
    MANIFEST_REJECTED_INVALID_URL,
    MANIFEST_REJECTED_MISSING_LICENSE,
    MANIFEST_REJECTED_MISSING_VERSION,
    MANIFEST_REJECTED_NETWORK_SOURCE,
    MANIFEST_REJECTED_UNKNOWN_SOURCE,
    MANIFEST_REJECTED_UNVERIFIED_CHECKSUM,
    MODE_ATTACK_BASELINE,
    MODE_ATTACK_PLUS_EXTERNAL,
    OUTCOME_LINKED,
    OUTCOME_REVIEW_AMBIGUOUS,
    OUTCOME_REVIEW_TYPE_CONFLICT,
    OUTCOME_UNMATCHED,
    SOURCE_ATTACK,
    SOURCE_MALPEDIA,
    SOURCE_MISP_GALAXY,
    KBEntry,
    MentionQuery,
    SourceTaggedAliasIndex,
    compute_sha256_hex,
    evaluate_external_kb_linking,
    render_markdown_report,
    summarize_gazetteer_json,
    validate_kb_entry_manifest,
)
from scripts import eval_external_kb_linking as cli

ROOT = Path(__file__).resolve().parent.parent


def _valid_entry(
    *,
    entry_id: str = "e-1",
    source: str = SOURCE_MALPEDIA,
    source_version: str = "2026-12-synthetic",
    license_id: str = "CC-BY-SA-4.0",
    sha256_digest: str = "b" * 64,
    sha256_verified: bool = True,
    canonical_name: str = "ExampleMalware",
    entity_type: str = ENTITY_MALWARE,
    external_id: str = "malpedia:win.example",
    external_url: str = "https://malpedia.example.org/details/win.example",
    aliases: tuple[str, ...] = (),
    offline_pinned: bool = True,
) -> KBEntry:
    """Build a valid synthetic KBEntry with overridable fields."""
    return KBEntry(
        entry_id=entry_id,
        source=source,
        source_version=source_version,
        license_id=license_id,
        sha256_digest=sha256_digest,
        sha256_verified=sha256_verified,
        canonical_name=canonical_name,
        entity_type=entity_type,
        external_id=external_id,
        external_url=external_url,
        aliases=aliases,
        offline_pinned=offline_pinned,
    )


def test_default_synthetic_evaluation_metrics_and_invariants() -> None:
    """Synthetic suite improves recall with zero silent wrong merges."""
    report = evaluate_external_kb_linking(seed=950)
    assert report.real_llm_executed is False
    assert report.live_network_executed is False
    assert report.scenario_count == 12
    assert report.baseline_metrics.mode == MODE_ATTACK_BASELINE
    assert report.extended_metrics.mode == MODE_ATTACK_PLUS_EXTERNAL

    assert report.baseline_metrics.true_positives == 4
    assert report.baseline_metrics.false_positives == 1
    assert report.baseline_metrics.false_negatives == 2
    assert report.extended_metrics.true_positives == 6
    assert report.extended_metrics.false_positives == 0
    assert report.extended_metrics.false_negatives == 0

    assert report.extended_metrics.precision == 1.0
    assert report.extended_metrics.recall == 1.0
    assert report.extended_metrics.f1 == 1.0
    assert report.recall_gain == pytest.approx(0.3333, abs=1e-4)
    assert report.silent_wrong_merge_count == 0
    assert report.conflict_review_routing_accuracy == 1.0
    assert report.conflict_review_correct == 3
    assert report.manifest_rejection_accuracy == 1.0
    assert report.manifest_rejection_correct == 4
    assert report.external_references_preservation_rate == 1.0
    assert report.external_references_preserved_count == 2
    assert report.order_invariance_rate == 1.0
    assert report.all_invariants_met is True


def test_determinism_across_repeated_runs_and_seeds() -> None:
    """Outputs are deterministic across identical runs and varying shuffle seeds."""
    first = evaluate_external_kb_linking(seed=950).to_dict()
    second = evaluate_external_kb_linking(seed=950).to_dict()
    third = evaluate_external_kb_linking(seed=42).to_dict()

    assert first == second
    assert first["extended_metrics"] == third["extended_metrics"]
    assert first["scenarios"] == third["scenarios"]


def test_manifest_validation_fail_closed_matrix() -> None:
    """Every manifest safety rule rejects invalid entries fail-closed."""
    assert validate_kb_entry_manifest(_valid_entry()).accepted is True
    assert validate_kb_entry_manifest(_valid_entry()).status == MANIFEST_ACCEPTED

    cases = [
        (_valid_entry(source="unknown_kb"), MANIFEST_REJECTED_UNKNOWN_SOURCE),
        (_valid_entry(offline_pinned=False), MANIFEST_REJECTED_NETWORK_SOURCE),
        (_valid_entry(source_version=""), MANIFEST_REJECTED_MISSING_VERSION),
        (_valid_entry(license_id="  "), MANIFEST_REJECTED_MISSING_LICENSE),
        (_valid_entry(sha256_digest="1234"), MANIFEST_REJECTED_INVALID_CHECKSUM),
        (_valid_entry(sha256_verified=False), MANIFEST_REJECTED_UNVERIFIED_CHECKSUM),
        (
            _valid_entry(external_url="http://malpedia.example.org/details/win.example"),
            MANIFEST_REJECTED_INVALID_URL,
        ),
        (
            _valid_entry(external_url="https://evil.example.net/details/win.example"),
            MANIFEST_REJECTED_INVALID_URL,
        ),
        (
            _valid_entry(
                external_url="https://user:token@malpedia.example.org/details/win.example"
            ),
            MANIFEST_REJECTED_INVALID_URL,
        ),
        (_valid_entry(entity_type="campaign"), MANIFEST_REJECTED_INVALID_ENTITY_TYPE),
    ]
    for entry, expected_status in cases:
        result = validate_kb_entry_manifest(entry)
        assert result.accepted is False
        assert result.status == expected_status


def test_compute_sha256_hex() -> None:
    """SHA-256 helper returns expected 64-char lowercase digest."""
    digest = compute_sha256_hex(b"offline-manifest")
    assert len(digest) == 64
    assert digest == digest.lower()


def test_conflict_routing_and_reference_merging() -> None:
    """Index routes type conflicts and ambiguity while merging exact overlaps."""
    entries = (
        _valid_entry(
            entry_id="a-1",
            source=SOURCE_ATTACK,
            canonical_name="SilverLark",
            entity_type=ENTITY_TOOL,
            external_id="S9100",
            external_url="https://attack.example.org/entities/S9100",
            aliases=("lark-tool",),
        ),
        _valid_entry(
            entry_id="m-1",
            source=SOURCE_MALPEDIA,
            canonical_name="SilverLark",
            entity_type=ENTITY_MALWARE,
            external_id="malpedia:win.silverlark",
            external_url="https://malpedia.example.org/details/win.silverlark",
        ),
        _valid_entry(
            entry_id="a-2",
            source=SOURCE_ATTACK,
            canonical_name="EchoBadger",
            entity_type=ENTITY_THREAT_ACTOR,
            external_id="G9101",
            external_url="https://attack.example.org/entities/G9101",
            aliases=("shared-alias",),
        ),
        _valid_entry(
            entry_id="g-2",
            source=SOURCE_MISP_GALAXY,
            canonical_name="RidgeFalcon",
            entity_type=ENTITY_THREAT_ACTOR,
            external_id="misp-galaxy:ridge-falcon",
            external_url="https://misp.example.org/galaxy/ridge-falcon",
            aliases=("shared-alias",),
        ),
        _valid_entry(
            entry_id="g-3",
            source=SOURCE_MISP_GALAXY,
            canonical_name="StormPulse",
            entity_type=ENTITY_THREAT_ACTOR,
            external_id="misp-galaxy:stormpulse",
            external_url="https://misp.example.org/galaxy/stormpulse",
        ),
        _valid_entry(
            entry_id="m-3",
            source=SOURCE_MALPEDIA,
            canonical_name="StormPulse",
            entity_type=ENTITY_MALWARE,
            external_id="malpedia:win.stormpulse",
            external_url="https://malpedia.example.org/details/win.stormpulse",
        ),
    )
    index = SourceTaggedAliasIndex(
        entries,
        allowed_sources=frozenset({SOURCE_ATTACK, SOURCE_MALPEDIA, SOURCE_MISP_GALAXY}),
        mode=MODE_ATTACK_PLUS_EXTERNAL,
    )

    overlap = index.resolve(MentionQuery("q1", "lark-tool", ENTITY_MALWARE))
    assert overlap.outcome == OUTCOME_LINKED
    assert overlap.canonical_name == "SilverLark"
    assert overlap.external_ids == ("S9100", "malpedia:win.silverlark")
    assert len(overlap.external_references) == 2

    ambig = index.resolve(MentionQuery("q2", "shared-alias", ENTITY_THREAT_ACTOR))
    assert ambig.outcome == OUTCOME_REVIEW_AMBIGUOUS
    assert ambig.routed_to_review is True
    assert ambig.conflict_candidates == ("G9101", "misp-galaxy:ridge-falcon")

    conflict = index.resolve(MentionQuery("q3", "stormpulse", ENTITY_THREAT_ACTOR))
    assert conflict.outcome == OUTCOME_REVIEW_TYPE_CONFLICT
    assert conflict.routed_to_review is True
    assert conflict.conflict_candidates == (
        "malpedia:win.stormpulse",
        "misp-galaxy:stormpulse",
    )

    unknown = index.resolve(MentionQuery("q4", "NoSuchEntity", ENTITY_TOOL))
    assert unknown.outcome == OUTCOME_UNMATCHED


def test_shipped_gazetteer_summary_read_only() -> None:
    """Read-only summary helper reads pipeline/data/gazetteer.json cleanly."""
    gaz_path = ROOT / "pipeline" / "data" / "gazetteer.json"
    summary = summarize_gazetteer_json(gaz_path)
    assert summary["entry_count"] > 1000
    assert summary["unique_entity_ids"] > 500
    assert summary["ambiguous_surface_forms"] >= 1


def test_cli_json_markdown_and_invalid_input(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI supports JSON/Markdown outputs and exits 2 on invalid input."""
    json_out = tmp_path / "eval.json"
    md_out = tmp_path / "eval.md"
    code = cli.main(
        ["--seed", "123", "--json", "--json-out", str(json_out), "--markdown-out", str(md_out)]
    )
    assert code == 0
    stdout = capsys.readouterr().out
    payload = json.loads(stdout)
    assert payload["seed"] == 123
    assert payload["silent_wrong_merge_count"] == 0
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload
    assert "# External KB Entity Linking Evaluation (#950)" in md_out.read_text(
        encoding="utf-8"
    )

    # Round-trip custom valid archived payload.
    custom = tmp_path / "custom.json"
    custom.write_text(
        json.dumps(
            {
                "dataset_version": "custom-test-v1",
                "scenarios": [
                    {
                        "scenario_id": "custom-1",
                        "title": "Custom Malpedia match",
                        "category": "external_kb_gain",
                        "description": "Minimal custom archive test.",
                        "entries": [_valid_entry().to_dict()],
                        "mention": {
                            "mention_id": "cm-1",
                            "surface_form": "ExampleMalware",
                            "entity_type": "malware",
                        },
                        "expected": {
                            "outcome": "linked",
                            "expected_external_ids": ["malpedia:win.example"],
                            "expected_canonical_name": "ExampleMalware",
                            "expected_sources": ["malpedia"],
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["--input", str(custom)]) == 0
    out_md = capsys.readouterr().out
    assert "custom-test-v1" in out_md

    # Invalid input files return exit code 2.
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    assert cli.main(["--input", str(bad_file)]) == 2
    assert cli.main(["--input", str(tmp_path / "missing.json")]) == 2

    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"scenarios": []}), encoding="utf-8")
    assert cli.main(["--input", str(bad_schema)]) == 2


def test_markdown_renderer_and_module_hygiene() -> None:
    """Markdown renders key sections and module defines no custom *Error classes."""
    report = evaluate_external_kb_linking()
    md = render_markdown_report(report)
    assert "## Mode comparison" in md
    assert "## Governance and safety metrics" in md
    assert "attack_only_baseline" in md
    assert "attack_plus_external_kbs" in md

    eval_path = ROOT / "evaluation" / "external_kb_linking_eval.py"
    tree = ast.parse(eval_path.read_text(encoding="utf-8"))
    error_classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert error_classes == []
    assert ast.get_docstring(tree) is not None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            assert ast.get_docstring(node), f"missing docstring on {node.name}"
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            assert ast.get_docstring(node), f"missing docstring on {node.name}"
            for child in node.body:
                if (
                    isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not child.name.startswith("_")
                ):
                    assert ast.get_docstring(child), (
                        f"missing docstring on {node.name}.{child.name}"
                    )
