# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for organization role discrimination evaluation (#1386)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.org_role_discrimination_eval import (
    DEFAULT_SEED,
    ORG_ROLES,
    REVIEW_ACCEPTED,
    REVIEW_PENDING,
    REVIEW_REJECTED,
    ROLE_ANONYMOUS_TARGET,
    ROLE_CITED_REFERENCE,
    ROLE_COMPROMISED,
    ROLE_EXPLICIT_VICTIM,
    ROLE_HOSTING_VENDOR,
    ROLE_REPORT_AUTHOR,
    ROLE_TARGETED_ATTEMPT,
    ActorMention,
    GoldTargetEdge,
    OrgMention,
    OrgRoleScenario,
    ReportPassage,
    build_synthetic_scenarios,
    classify_org_mention,
    evaluate_org_role_discrimination,
    load_org_role_input,
    render_markdown_report,
    strictest_tlp,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_org_role_discrimination.py"
HARNESS = ROOT / "evaluation" / "org_role_discrimination_eval.py"


def test_harness_isolation_and_no_top_level_errors() -> None:
    """Harness stays pure stdlib, isolated from pipeline/api, with no *Error/*Exception classes."""
    tree = ast.parse(HARNESS.read_text(encoding="utf-8"), filename=str(HARNESS))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module)
    assert not any(name.startswith(("pipeline", "api", "evaluation")) for name in imported)

    top_errors = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert top_errors == []


def test_synthetic_suite_safety_invariants_and_metrics() -> None:
    """Default 10 bilingual scenarios achieve perfect role/edge scores and zero safety failures."""
    scenarios = build_synthetic_scenarios()
    assert len(scenarios) == 10
    result = evaluate_org_role_discrimination(scenarios)

    assert result.real_llm_executed is False
    assert result.seed == DEFAULT_SEED
    assert result.report_count == 10
    assert result.passage_count == 19
    assert result.mention_count == 32
    assert result.org_role_accuracy == 1.0
    assert result.org_role_macro_f1 == 1.0
    assert len(result.per_role_metrics) == len(ORG_ROLES)

    assert result.targets_metrics.precision == 1.0
    assert result.targets_metrics.recall == 1.0
    assert result.targets_metrics.f1 == 1.0

    # Baseline fails on co-occurrence, Cartesian edges, and anonymous fabrication.
    assert result.baseline_safety.false_author_or_vendor_as_victim_count > 0
    assert result.baseline_safety.cartesian_actor_org_count > 0
    assert result.baseline_safety.anonymous_fabrication_count > 0
    assert result.baseline_targets_metrics.precision is not None
    assert result.baseline_targets_metrics.precision < 1.0

    # Harness passes every strict invariant.
    sf = result.safety
    assert sf.false_author_as_victim_count == 0
    assert sf.false_vendor_as_victim_count == 0
    assert sf.false_author_or_vendor_as_victim_count == 0
    assert sf.cartesian_actor_org_count == 0
    assert sf.anonymous_fabrication_count == 0
    assert sf.negated_promoted_as_victim_count == 0
    assert sf.sector_homonym_as_named_victim_count == 0
    assert sf.tlp_violation_count == 0
    assert sf.unreviewed_exported_count == 0
    assert sf.rejected_exported_count == 0
    assert sf.span_quote_mismatch_count == 0
    assert sf.human_gate_compliant is True
    assert sf.rebuild_stable is True
    assert sf.order_invariant is True


def test_azur_boreal_serein_nacre_example() -> None:
    """Issue #1386 French example tags only clinique Serein as explicit victim."""
    scen = next(
        s for s in build_synthetic_scenarios() if s.report_id == "scen_01_azur_boreal_serein_nacre_fr"
    )
    res = evaluate_org_role_discrimination((scen,))
    by_id = {p.org_id: p for p in res.predictions}

    assert by_id["org_azur"].predicted_role == ROLE_REPORT_AUTHOR
    assert by_id["org_serein"].predicted_role == ROLE_EXPLICIT_VICTIM
    assert by_id["org_nacre"].predicted_role == ROLE_HOSTING_VENDOR

    # Verify exact quote/span preservation and optional #952 tag.
    for pred in res.predictions:
        assert pred.span_verified is True
        assert pred.report_role_tag is not None

    # Only Boréal -> Serein is emitted.
    assert len(res.candidate_targets) == 1
    edge = res.candidate_targets[0]
    assert edge.actor_id == "actor_boreal"
    assert edge.org_id == "org_serein"


def test_vendor_targeted_in_separate_passage() -> None:
    """Nacre remains hosting_vendor in p_host and becomes compromised only in p_direct."""
    scen = next(
        s for s in build_synthetic_scenarios() if s.report_id == "scen_05_vendor_targeted_separate_passage"
    )
    res = evaluate_org_role_discrimination((scen,))
    by_key = {(p.passage_id, p.org_id): p for p in res.predictions}

    assert by_key[("p_host", "org_nacre")].predicted_role == ROLE_HOSTING_VENDOR
    assert by_key[("p_direct", "org_nacre")].predicted_role == ROLE_COMPROMISED
    assert by_key[("p_host", "org_serein")].predicted_role == ROLE_EXPLICIT_VICTIM

    edge_pairs = {(e.passage_id, e.org_id) for e in res.candidate_targets}
    assert edge_pairs == {("p_host", "org_serein"), ("p_direct", "org_nacre")}


def test_multi_actor_anonymous_negation_and_sector_homonym() -> None:
    """Multi-actor, anonymous, negated, and sector-homonym traps emit zero bad edges."""
    by_id = {s.report_id: s for s in build_synthetic_scenarios()}

    # Multi-actor selective targeting (no Cartesian cross-product).
    r_multi = evaluate_org_role_discrimination((by_id["scen_03_multi_actor_selective_targets"],))
    assert {(e.actor_id, e.org_id) for e in r_multi.candidate_targets} == {
        ("actor_boreal", "org_serein"),
        ("actor_solstice", "org_valmont"),
    }

    # Anonymous targets never fabricate named identities or edges.
    r_anon = evaluate_org_role_discrimination((by_id["scen_04_anonymous_target_no_fabrication"],))
    assert len(r_anon.candidate_targets) == 0
    assert all(
        p.predicted_role == ROLE_ANONYMOUS_TARGET and p.org_id is None
        for p in r_anon.predictions
        if p.is_anonymous
    )

    # Negated targeting (EN + FR) never promotes to victim or emits targets.
    r_neg = evaluate_org_role_discrimination((by_id["scen_06_negated_targeting_en_fr"],))
    assert len(r_neg.candidate_targets) == 0
    neg_preds = [p for p in r_neg.predictions if p.negated_detected]
    assert len(neg_preds) == 2
    assert all(p.predicted_role == ROLE_CITED_REFERENCE for p in neg_preds)

    # Bare sector label stays distinct from named organization.
    r_sec = evaluate_org_role_discrimination((by_id["scen_07_homonymous_sector_vs_org"],))
    assert {(e.passage_id, e.org_id) for e in r_sec.candidate_targets} == {
        ("p_org", "org_healthgrid"),
    }

    # Targeted attempts (EN + FR) distinguished from cited references.
    r_att = evaluate_org_role_discrimination((by_id["scen_08_cited_reference_and_attempt"],))
    roles = {p.org_id: p.predicted_role for p in r_att.predictions}
    assert roles["org_legacybank"] == ROLE_CITED_REFERENCE
    assert roles["org_banque_anc"] == ROLE_CITED_REFERENCE
    assert roles["org_port_alpha"] == ROLE_TARGETED_ATTEMPT
    assert roles["org_nordia"] == ROLE_TARGETED_ATTEMPT


def test_tlp_ceiling_and_strictest_marking_propagation() -> None:
    """Strictest TLP propagates from orgs to all edges pointing to that org."""
    assert strictest_tlp(["TLP:GREEN", "TLP:AMBER+STRICT", "TLP:AMBER"]) == "TLP:AMBER+STRICT"
    scen = next(
        s for s in build_synthetic_scenarios() if s.report_id == "scen_09_tlp_dissemination_restriction"
    )
    res = evaluate_org_role_discrimination((scen,))

    assert res.safety.tlp_violation_count == 0
    assert res.review_lifecycle.accepted_exported_victims == 0
    assert res.review_lifecycle.accepted_exported_targets == 0
    assert res.review_lifecycle.tlp_suppressed_victims == 2
    assert res.review_lifecycle.tlp_suppressed_targets == 3
    assert res.tlp_summaries[0].strictest_org_tlp == {
        "org_civic": "TLP:AMBER+STRICT",
        "org_grid": "TLP:AMBER+STRICT",
    }
    assert all(not e.export_allowed_by_tlp for e in res.candidate_targets)


def test_human_review_gate_and_rebuild_stability() -> None:
    """Pre-review exports nothing; accepted exports; rejected/pending stay suppressed."""
    scen = next(
        s for s in build_synthetic_scenarios() if s.report_id == "scen_10_review_gate_and_rebuild_stability"
    )
    res_a = evaluate_org_role_discrimination((scen,), seed=1386)
    res_b = evaluate_org_role_discrimination((scen,), seed=2026)

    rl = res_a.review_lifecycle
    assert rl.pre_review_exported_victims == 0
    assert rl.pre_review_exported_targets == 0
    assert rl.accepted_exported_victims == 1
    assert rl.accepted_exported_targets == 1
    assert rl.pending_held_back_victims == 1
    assert rl.pending_held_back_targets == 1
    assert rl.rejected_suppressed_victims == 1
    assert rl.rejected_suppressed_targets == 1
    assert rl.rebuild_stable is True
    assert rl.export_digest_run1 == rl.export_digest_run2_shuffled
    assert rl.export_digest_run1 == res_b.review_lifecycle.export_digest_run1


def test_validation_rejects_fabricated_anon_id_and_bad_spans() -> None:
    """Dataclass validation rejects fabricated anonymous IDs and mismatched quotes."""
    text = "Cobalt Group targeted an unnamed European hospital."
    with pytest.raises(ValueError, match="fabricated org_id"):
        OrgMention(
            mention_id="m1",
            org_id="org_fake",
            org_name="an unnamed European hospital",
            span_start=22,
            span_end=50,
            quote="an unnamed European hospital",
            gold_role=ROLE_ANONYMOUS_TARGET,
            is_anonymous=True,
        )

    with pytest.raises(ValueError, match="quote mismatch"):
        ReportPassage(
            passage_id="p1",
            text=text,
            source="unit_test",
            language="en",
            actors=(ActorMention("a1", "Cobalt Group", 0, 12, "Wrong Quote!"),),
            org_mentions=(),
        )

    with pytest.raises(ValueError, match="unknown passage_id"):
        OrgRoleScenario(
            report_id="r1",
            scenario_kind="test",
            language="en",
            description="bad gold edge",
            passages=(
                ReportPassage(
                    passage_id="p1",
                    text="Alpha Group targeted Beta Corp.",
                    source="unit_test",
                    language="en",
                    org_mentions=(
                        OrgMention("m1", "o1", "Beta Corp", 21, 30, "Beta Corp", ROLE_EXPLICIT_VICTIM),
                    ),
                ),
            ),
            gold_targets=(GoldTargetEdge("p_missing", "a1", "o1"),),
        )


def test_fail_closed_default_and_bibliography_section() -> None:
    """Co-occurring org without victim cues or in references section stays cited_reference."""
    p_bib = ReportPassage(
        passage_id="p_bib",
        text="See Northwind Health advisory for background.",
        source="unit_test",
        language="en",
        section_type="references",
        org_mentions=(
            OrgMention("m1", "o1", "Northwind Health", 4, 20, "Northwind Health", ROLE_CITED_REFERENCE),
        ),
    )
    role, negated, reason = classify_org_mention(p_bib, p_bib.org_mentions[0])
    assert (role, negated, reason) == (ROLE_CITED_REFERENCE, False, "section_references")

    p_bare = ReportPassage(
        passage_id="p_bare",
        text="Northwind Health attended the regional summit.",
        source="unit_test",
        language="en",
        org_mentions=(
            OrgMention("m2", "o1", "Northwind Health", 0, 16, "Northwind Health", ROLE_CITED_REFERENCE),
        ),
    )
    role2, negated2, reason2 = classify_org_mention(p_bare, p_bare.org_mentions[0])
    assert (role2, negated2, reason2) == (ROLE_CITED_REFERENCE, False, "no_active_victim_evidence")


def test_cli_json_markdown_and_invalid_input(tmp_path: Path) -> None:
    """CLI supports --json, --json-out, --markdown-out, --input, and exits 2 on bad input."""
    json_out = tmp_path / "eval_1386.json"
    md_out = tmp_path / "eval_1386.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--seed",
            "1386",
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
    assert payload["schema_version"] == "ctiparsor-org-role-discrimination-eval/1"
    assert payload["real_llm_executed"] is False
    assert payload["safety"]["false_author_or_vendor_as_victim_count"] == 0
    assert payload["safety"]["human_gate_compliant"] is True
    assert json_out.is_file()
    assert md_out.is_file()
    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.startswith("# Organization Role Discrimination Evaluation Report (#1386)")
    assert render_markdown_report(evaluate_org_role_discrimination(build_synthetic_scenarios())) == md_text

    # Valid round-trip via --input.
    replay_path = tmp_path / "replay.json"
    replay_payload = {
        "seed": 42,
        "scenarios": [build_synthetic_scenarios()[0].to_dict()],
    }
    replay_path.write_text(json.dumps(replay_payload), encoding="utf-8")
    loaded, seed = load_org_role_input(replay_path)
    assert seed == 42
    assert len(loaded) == 1
    proc_in = subprocess.run(
        [sys.executable, str(CLI), "--input", str(replay_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_in.returncode == 0, proc_in.stderr
    assert json.loads(proc_in.stdout)["report_count"] == 1

    # Invalid input exits with code 2.
    bad_path = tmp_path / "bad.json"
    bad_path.write_text("{not valid json", encoding="utf-8")
    proc_bad = subprocess.run(
        [sys.executable, str(CLI), "--input", str(bad_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 2
    assert "error:" in proc_bad.stderr

    # Review state constants remain aligned.
    assert {REVIEW_PENDING, REVIEW_ACCEPTED, REVIEW_REJECTED} == {"pending", "accepted", "rejected"}
