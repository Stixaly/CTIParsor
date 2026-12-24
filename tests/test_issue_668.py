"""Tests for economic LLM verification modes and unverified-claim accounting (#668)."""
from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.verification_budget_eval import (
    DEFAULT_DOCUMENT_SHA256,
    DEFAULT_PIPELINE_REVISION,
    DEFAULT_VERIFICATION_FIXTURES,
    evaluate_verification_modes,
    render_evaluation_markdown,
)
from pipeline.verification_budget import (
    EXPORT_EXCLUDE,
    EXPORT_EXCLUDE_REJECTED,
    EXPORT_HOLD_FOR_REVIEW,
    EXPORT_INCLUDE_UNVERIFIED,
    EXPORT_VERIFIED,
    MODE_DETERMINISTIC_SAMPLE,
    MODE_FULL,
    MODE_IMPACT_PRIORITY,
    STATUS_REJECTED,
    STATUS_UNVERIFIED_BUDGET,
    STATUS_VERIFIED,
    VALID_MODES,
    VALID_UNVERIFIED_EXPORT_POLICIES,
    VerificationBudgetPolicy,
    VerificationClaim,
    VerificationDecision,
    apply_verification_outcomes,
    compute_claim_impact_score,
    plan_verification,
)

REPO = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO / "scripts" / "eval_verification_budget.py"


def _sample_claims() -> list[VerificationClaim]:
    return [
        VerificationClaim(
            claim_id=f"claim-{idx:02d}",
            source_value="APT-Example",
            relationship_type="attributed-to" if idx % 2 == 0 else "related-to",
            target_value=f"Target-{idx:02d}",
            source_type="intrusion-set",
            target_type="identity",
            confidence=0.45 if idx < 4 else 0.92,
            evidence_count=1 if idx < 4 else 3,
            has_direct_quote=idx >= 4,
            is_high_impact=idx < 2,
        )
        for idx in range(10)
    ]


def test_default_policy_is_full_and_safe_hold() -> None:
    policy = VerificationBudgetPolicy()
    assert policy.mode == MODE_FULL
    assert policy.sample_rate == 1.0
    assert policy.max_verifications is None
    assert policy.unverified_export_policy == EXPORT_HOLD_FOR_REVIEW
    assert VALID_MODES == (MODE_FULL, MODE_DETERMINISTIC_SAMPLE, MODE_IMPACT_PRIORITY)
    assert VALID_UNVERIFIED_EXPORT_POLICIES == (
        EXPORT_HOLD_FOR_REVIEW,
        EXPORT_INCLUDE_UNVERIFIED,
        EXPORT_EXCLUDE,
    )

    claims = _sample_claims()
    plan = plan_verification(
        claims,
        document_sha256=DEFAULT_DOCUMENT_SHA256,
        pipeline_revision=DEFAULT_PIPELINE_REVISION,
    )
    assert plan.mode == MODE_FULL
    assert plan.total_claims == len(claims)
    assert plan.selected_count == len(claims)
    assert plan.unverified_count == 0
    assert all(d.selected_for_llm for d in plan.decisions)
    assert all(d.verification_status == STATUS_UNVERIFIED_BUDGET for d in plan.decisions)


def test_deterministic_sample_invariant_under_shuffle_and_sensitive_to_inputs() -> None:
    claims = _sample_claims()
    policy = VerificationBudgetPolicy(mode=MODE_DETERMINISTIC_SAMPLE, sample_rate=0.4)

    baseline = plan_verification(
        claims,
        document_sha256="aaa111",
        pipeline_revision="rev-1",
        policy=policy,
    )
    assert baseline.selected_count == 4
    assert baseline.unverified_count == 6

    shuffled = list(claims)
    rng = random.Random(42)
    for _ in range(5):
        rng.shuffle(shuffled)
        repeated = plan_verification(
            shuffled,
            document_sha256="aaa111",
            pipeline_revision="rev-1",
            policy=policy,
        )
        assert repeated == baseline

    other_rev = plan_verification(
        claims,
        document_sha256="aaa111",
        pipeline_revision="rev-2",
        policy=policy,
    )
    other_doc = plan_verification(
        claims,
        document_sha256="bbb222",
        pipeline_revision="rev-1",
        policy=policy,
    )
    base_selected = {d.claim_id for d in baseline.decisions if d.selected_for_llm}
    rev_selected = {d.claim_id for d in other_rev.decisions if d.selected_for_llm}
    doc_selected = {d.claim_id for d in other_doc.decisions if d.selected_for_llm}
    assert rev_selected != base_selected or doc_selected != base_selected
    # Check across a larger pool so hash collisions are practically impossible.
    many_claims = [
        VerificationClaim(
            claim_id=f"c-{i:03d}",
            source_value="Actor",
            relationship_type="uses",
            target_value=f"T10{i:02d}",
            source_type="intrusion-set",
            target_type="attack-pattern",
            confidence=0.7,
            evidence_count=2,
            has_direct_quote=True,
        )
        for i in range(40)
    ]
    p_base = plan_verification(many_claims, document_sha256="doc-a", pipeline_revision="rev-a", policy=policy)
    p_rev = plan_verification(many_claims, document_sha256="doc-a", pipeline_revision="rev-b", policy=policy)
    p_doc = plan_verification(many_claims, document_sha256="doc-b", pipeline_revision="rev-a", policy=policy)
    s_base = {d.claim_id for d in p_base.decisions if d.selected_for_llm}
    s_rev = {d.claim_id for d in p_rev.decisions if d.selected_for_llm}
    s_doc = {d.claim_id for d in p_doc.decisions if d.selected_for_llm}
    assert s_rev != s_base
    assert s_doc != s_base


def test_max_verifications_caps_selection_and_handles_zero() -> None:
    claims = _sample_claims()
    capped = VerificationBudgetPolicy(
        mode=MODE_DETERMINISTIC_SAMPLE,
        sample_rate=0.9,
        max_verifications=2,
    )
    plan = plan_verification(claims, document_sha256="doc", pipeline_revision="rev", policy=capped)
    assert plan.selected_count == 2
    assert plan.unverified_count == 8

    zero_cap = VerificationBudgetPolicy(
        mode=MODE_IMPACT_PRIORITY,
        sample_rate=1.0,
        max_verifications=0,
    )
    zero_plan = plan_verification(claims, document_sha256="doc", pipeline_revision="rev", policy=zero_cap)
    assert zero_plan.selected_count == 0
    assert zero_plan.unverified_count == len(claims)


def test_impact_priority_ranks_risky_claims_ahead_of_quoted_high_confidence() -> None:
    risky = VerificationClaim(
        claim_id="risky",
        source_value="APT-X",
        relationship_type="attributed-to",
        target_value="Org-Z",
        source_type="intrusion-set",
        target_type="threat-actor",
        confidence=0.40,
        evidence_count=1,
        has_direct_quote=False,
        is_high_impact=True,
    )
    medium = VerificationClaim(
        claim_id="medium",
        source_value="Malware-A",
        relationship_type="targets",
        target_value="Finance",
        source_type="malware",
        target_type="identity",
        confidence=0.70,
        evidence_count=2,
        has_direct_quote=True,
        is_high_impact=False,
    )
    safe = VerificationClaim(
        claim_id="safe",
        source_value="Malware-A",
        relationship_type="related-to",
        target_value="203.0.113.5",
        source_type="malware",
        target_type="ipv4-addr",
        confidence=0.97,
        evidence_count=5,
        has_direct_quote=True,
        is_high_impact=False,
    )
    policy = VerificationBudgetPolicy(mode=MODE_IMPACT_PRIORITY, sample_rate=0.34, max_verifications=1)
    assert compute_claim_impact_score(risky, policy) > compute_claim_impact_score(medium, policy)
    assert compute_claim_impact_score(medium, policy) > compute_claim_impact_score(safe, policy)

    plan = plan_verification(
        [safe, medium, risky],
        document_sha256="doc-impact",
        pipeline_revision="rev-impact",
        policy=policy,
    )
    selected = [d.claim_id for d in plan.decisions if d.selected_for_llm]
    assert selected == ["risky"]


def test_structural_non_promotion_invariant_in_decision() -> None:
    with pytest.raises(ValueError, match="cannot be marked"):
        VerificationDecision(
            claim_id="c1",
            selected_for_llm=False,
            verification_status=STATUS_VERIFIED,
            export_disposition=EXPORT_VERIFIED,
            selection_reason="unselected_budget",
            impact_score=0.5,
        )
    with pytest.raises(ValueError, match="cannot be marked"):
        VerificationDecision(
            claim_id="c2",
            selected_for_llm=False,
            verification_status=STATUS_REJECTED,
            export_disposition=EXPORT_EXCLUDE_REJECTED,
            selection_reason="unselected_budget",
            impact_score=0.5,
        )


@pytest.mark.parametrize("export_policy", VALID_UNVERIFIED_EXPORT_POLICIES)
def test_apply_outcomes_zero_silent_promotion_across_all_export_policies(export_policy: str) -> None:
    claims = _sample_claims()[:4]
    policy = VerificationBudgetPolicy(
        mode=MODE_IMPACT_PRIORITY,
        sample_rate=0.5,
        max_verifications=2,
        unverified_export_policy=export_policy,
    )
    plan = plan_verification(claims, document_sha256="doc-o", pipeline_revision="rev-o", policy=policy)
    selected_ids = sorted(d.claim_id for d in plan.decisions if d.selected_for_llm)
    unselected_ids = sorted(d.claim_id for d in plan.decisions if not d.selected_for_llm)
    assert len(selected_ids) == 2
    assert len(unselected_ids) == 2

    # First selected claim verified, second selected claim missing verdict;
    # deliberately pass spurious True verdicts for unselected claims too.
    verdicts = {
        selected_ids[0]: True,
        unselected_ids[0]: True,
        unselected_ids[1]: False,
    }
    outcomes = {d.claim_id: d for d in apply_verification_outcomes(plan, verdicts, policy)}

    assert outcomes[selected_ids[0]].verification_status == STATUS_VERIFIED
    assert outcomes[selected_ids[0]].export_disposition == EXPORT_VERIFIED

    # Missing verdict on a selected claim MUST remain unverified_budget.
    assert outcomes[selected_ids[1]].verification_status == STATUS_UNVERIFIED_BUDGET
    assert outcomes[selected_ids[1]].export_disposition == export_policy
    assert outcomes[selected_ids[1]].selection_reason.endswith(":missing_verdict")

    # Unselected claims MUST remain unverified_budget even with spurious verdict entries.
    for uid in unselected_ids:
        assert outcomes[uid].selected_for_llm is False
        assert outcomes[uid].verification_status == STATUS_UNVERIFIED_BUDGET
        assert outcomes[uid].export_disposition == export_policy


def test_apply_outcomes_handles_rejected_and_non_bool_verdict() -> None:
    claims = _sample_claims()[:1]
    policy = VerificationBudgetPolicy(mode=MODE_FULL)
    plan = plan_verification(claims, document_sha256="doc-r", pipeline_revision="rev-r", policy=policy)
    cid = claims[0].claim_id

    outcomes = apply_verification_outcomes(plan, {cid: False}, policy)
    assert outcomes[0].verification_status == STATUS_REJECTED
    assert outcomes[0].export_disposition == EXPORT_EXCLUDE_REJECTED

    with pytest.raises(ValueError, match="must be a bool"):
        apply_verification_outcomes(plan, {cid: "yes"}, policy)  # type: ignore[dict-item]


def test_serialization_and_validation_errors() -> None:
    claim = _sample_claims()[0]
    policy = VerificationBudgetPolicy(mode=MODE_IMPACT_PRIORITY, sample_rate=0.5, max_verifications=3)
    plan = plan_verification([claim], document_sha256="doc-s", pipeline_revision="rev-s", policy=policy)

    assert claim.to_dict()["claim_id"] == claim.claim_id
    assert policy.to_dict()["mode"] == MODE_IMPACT_PRIORITY
    plan_dict = plan.to_dict()
    assert plan_dict["total_claims"] == 1
    assert plan_dict["decisions"][0]["claim_id"] == claim.claim_id

    with pytest.raises(ValueError):
        VerificationBudgetPolicy(mode="unknown")
    with pytest.raises(ValueError):
        VerificationBudgetPolicy(sample_rate=1.5)
    with pytest.raises(ValueError):
        VerificationBudgetPolicy(sample_rate=float("nan"))
    with pytest.raises(ValueError):
        VerificationBudgetPolicy(unverified_export_policy="promote_silently")
    with pytest.raises(ValueError):
        plan_verification([claim, claim], document_sha256="d", pipeline_revision="r")


def test_offline_evaluation_harness_and_markdown() -> None:
    assert len(DEFAULT_VERIFICATION_FIXTURES) >= 10
    report = evaluate_verification_modes(sample_rate=0.5)
    assert report["is_real_llm"] is False
    assert report["source"] == "synthetic_offline_fixture"
    assert report["default_mode"] == MODE_FULL
    assert report["baseline_mode"] == MODE_FULL
    assert len(report["scenarios"]) == 6

    for row in report["scenarios"]:
        assert row["silently_promoted_count"] == 0
        assert 0.0 <= row["precision"] <= 1.0
        assert 0.0 <= row["recall"] <= 1.0
        assert 0.0 <= row["f1"] <= 1.0

    # Baseline full mode verifies every claim and has zero unverified claims.
    full_rows = [r for r in report["scenarios"] if r["mode"] == MODE_FULL]
    assert all(r["unverified_count"] == 0 and r["llm_calls_saved"] == 0 for r in full_rows)

    # Impact priority should catch at least as many false positives as deterministic sampling on the fixture.
    sample_hold = next(
        r for r in report["scenarios"]
        if r["mode"] == MODE_DETERMINISTIC_SAMPLE and r["unverified_export_policy"] == EXPORT_HOLD_FOR_REVIEW
    )
    impact_hold = next(
        r for r in report["scenarios"]
        if r["mode"] == MODE_IMPACT_PRIORITY and r["unverified_export_policy"] == EXPORT_HOLD_FOR_REVIEW
    )
    assert impact_hold["rejected_fp"] >= sample_hold["rejected_fp"]

    md = render_evaluation_markdown(report)
    assert "synthetic_offline_fixture" in md
    assert "is_real_llm=False" in md
    assert "impact_priority" in md
    assert "deterministic_sample" in md


def test_cli_outputs_json_and_markdown_and_rejects_bad_rate(tmp_path: Path) -> None:
    out_json = tmp_path / "nested" / "eval.json"
    out_md = tmp_path / "nested" / "eval.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--sample-rate",
            "0.5",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert payload["is_real_llm"] is False
    assert payload["source"] == "synthetic_offline_fixture"
    assert json.loads(out_json.read_text(encoding="utf-8")) == payload
    assert "# Offline Verification Budget Comparison (#668)" in out_md.read_text(encoding="utf-8")

    bad = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--sample-rate", "1.2"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
