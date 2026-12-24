"""Offline comparative evaluation harness for economic LLM verification modes (#668).

This harness evaluates ``full`` (baseline), ``deterministic_sample``, and
``impact_priority`` across export policies on a curated synthetic fixture suite.
Every report explicitly records ``is_real_llm=False`` and
``source="synthetic_offline_fixture"`` so it cannot be mistaken for a real-LLM
bundle evaluation on AnnoCTR dev or the in-house gold set.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pipeline.verification_budget import (
    EXPORT_HOLD_FOR_REVIEW,
    EXPORT_INCLUDE_UNVERIFIED,
    EXPORT_VERIFIED,
    MODE_DETERMINISTIC_SAMPLE,
    MODE_FULL,
    MODE_IMPACT_PRIORITY,
    STATUS_REJECTED,
    STATUS_UNVERIFIED_BUDGET,
    STATUS_VERIFIED,
    VerificationBudgetPolicy,
    VerificationClaim,
    apply_verification_outcomes,
    plan_verification,
)

DEFAULT_DOCUMENT_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
DEFAULT_PIPELINE_REVISION = "fixture-eval-668-v1"


@dataclass(frozen=True)
class FixtureClaim:
    """Synthetic CTI claim with ground-truth label and simulated verifier cost."""

    claim: VerificationClaim
    is_true: bool
    llm_verdict: bool
    estimated_tokens: int
    estimated_latency_ms: int


DEFAULT_VERIFICATION_FIXTURES: tuple[FixtureClaim, ...] = (
    # High-impact risky claims with several false positives (where impact_priority focuses budget).
    FixtureClaim(
        claim=VerificationClaim("c01", "APT-Echo", "attributed-to", "Helios Group", "intrusion-set",
                                "threat-actor", 0.42, 1, False, is_high_impact=True),
        is_true=False, llm_verdict=False, estimated_tokens=540, estimated_latency_ms=1150,
    ),
    FixtureClaim(
        claim=VerificationClaim("c02", "CobaltLoader", "targets", "Energy Sector", "malware",
                                "identity", 0.48, 1, False, is_high_impact=True),
        is_true=False, llm_verdict=False, estimated_tokens=520, estimated_latency_ms=1100,
    ),
    FixtureClaim(
        claim=VerificationClaim("c03", "PhantomDrop", "exploits", "CVE-2025-1042", "malware",
                                "vulnerability", 0.55, 1, False, is_high_impact=True),
        is_true=True, llm_verdict=True, estimated_tokens=500, estimated_latency_ms=1050,
    ),
    FixtureClaim(
        claim=VerificationClaim("c04", "NightOwl", "exfiltrates-to", "198.51.100.44", "malware",
                                "ipv4-addr", 0.39, 1, False, is_high_impact=True),
        is_true=False, llm_verdict=False, estimated_tokens=560, estimated_latency_ms=1200,
    ),
    FixtureClaim(
        claim=VerificationClaim("c05", "APT-Echo", "uses", "T1059", "intrusion-set",
                                "attack-pattern", 0.58, 1, False, is_high_impact=False),
        is_true=False, llm_verdict=False, estimated_tokens=480, estimated_latency_ms=980,
    ),
    FixtureClaim(
        claim=VerificationClaim("c06", "KestrelRAT", "delivers", "Stage2.dll", "malware",
                                "file", 0.61, 1, False, is_high_impact=True),
        is_true=True, llm_verdict=True, estimated_tokens=490, estimated_latency_ms=1020,
    ),
    FixtureClaim(
        claim=VerificationClaim("c07", "SilverWisp", "attributed-to", "Country-X", "campaign",
                                "location", 0.44, 1, False, is_high_impact=True),
        is_true=False, llm_verdict=False, estimated_tokens=530, estimated_latency_ms=1120,
    ),
    FixtureClaim(
        claim=VerificationClaim("c08", "RustyPipe", "targets", "Healthcare", "malware",
                                "identity", 0.52, 1, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=460, estimated_latency_ms=940,
    ),
    FixtureClaim(
        claim=VerificationClaim("c09", "SandViper", "uses", "T1566", "threat-actor",
                                "attack-pattern", 0.63, 2, False, is_high_impact=False),
        is_true=False, llm_verdict=False, estimated_tokens=450, estimated_latency_ms=910,
    ),
    FixtureClaim(
        claim=VerificationClaim("c10", "SandViper", "exploits", "CVE-2024-9901", "threat-actor",
                                "vulnerability", 0.68, 2, True, is_high_impact=True),
        is_true=True, llm_verdict=True, estimated_tokens=470, estimated_latency_ms=960,
    ),
    # Well-evidenced, high-confidence, quoted claims (mostly true positives).
    FixtureClaim(
        claim=VerificationClaim("c11", "CobaltLoader", "indicates", "203.0.113.10", "malware",
                                "ipv4-addr", 0.94, 4, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=410, estimated_latency_ms=820,
    ),
    FixtureClaim(
        claim=VerificationClaim("c12", "KestrelRAT", "related-to", "malicious.example", "malware",
                                "domain-name", 0.92, 3, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=400, estimated_latency_ms=800,
    ),
    FixtureClaim(
        claim=VerificationClaim("c13", "RustyPipe", "communicates-with", "192.0.2.77", "malware",
                                "ipv4-addr", 0.95, 5, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=390, estimated_latency_ms=790,
    ),
    FixtureClaim(
        claim=VerificationClaim("c14", "PhantomDrop", "indicates", "dropper.example", "malware",
                                "domain-name", 0.91, 3, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=405, estimated_latency_ms=810,
    ),
    FixtureClaim(
        claim=VerificationClaim("c15", "APT-Echo", "related-to", "Finance", "intrusion-set",
                                "identity", 0.90, 4, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=395, estimated_latency_ms=805,
    ),
    FixtureClaim(
        claim=VerificationClaim("c16", "NightOwl", "indicates", "c2.example", "malware",
                                "domain-name", 0.93, 3, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=415, estimated_latency_ms=830,
    ),
    FixtureClaim(
        claim=VerificationClaim("c17", "SilverWisp", "related-to", "Telecom", "campaign",
                                "identity", 0.89, 3, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=410, estimated_latency_ms=825,
    ),
    FixtureClaim(
        claim=VerificationClaim("c18", "SandViper", "related-to", "European Union", "threat-actor",
                                "location", 0.88, 2, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=420, estimated_latency_ms=840,
    ),
    FixtureClaim(
        claim=VerificationClaim("c19", "KestrelRAT", "indicates", "hash-abc123", "malware",
                                "file", 0.96, 4, True, is_high_impact=False),
        is_true=True, llm_verdict=True, estimated_tokens=385, estimated_latency_ms=780,
    ),
    FixtureClaim(
        claim=VerificationClaim("c20", "CobaltLoader", "related-to", "beacon.example", "malware",
                                "domain-name", 0.86, 2, True, is_high_impact=False),
        is_true=False, llm_verdict=False, estimated_tokens=425, estimated_latency_ms=860,
    ),
)


def _safe_ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator > 0 else 0.0


def _compute_f1(precision: float, recall: float) -> float:
    denom = precision + recall
    return round(2.0 * precision * recall / denom, 4) if denom > 0.0 else 0.0


def evaluate_verification_modes(
    sample_rate: float = 0.5,
    *,
    fixtures: Sequence[FixtureClaim] | None = None,
    document_sha256: str = DEFAULT_DOCUMENT_SHA256,
    pipeline_revision: str = DEFAULT_PIPELINE_REVISION,
) -> dict[str, Any]:
    """Compare ``full``, ``deterministic_sample``, and ``impact_priority`` offline.

    Evaluates each mode under both ``hold_for_review`` and
    ``export_marked_unverified`` export policies. Marks output explicitly as
    synthetic offline data (``is_real_llm=False``).
    """
    active_fixtures = tuple(fixtures) if fixtures is not None else DEFAULT_VERIFICATION_FIXTURES
    claims = tuple(item.claim for item in active_fixtures)
    by_id = {item.claim.claim_id: item for item in active_fixtures}
    verdicts = {item.claim.claim_id: item.llm_verdict for item in active_fixtures}

    total_claims = len(active_fixtures)
    total_true = sum(1 for item in active_fixtures if item.is_true)
    total_false = total_claims - total_true
    total_tokens = sum(item.estimated_tokens for item in active_fixtures)
    total_latency_ms = sum(item.estimated_latency_ms for item in active_fixtures)

    mode_specs = (
        (MODE_FULL, 1.0),
        (MODE_DETERMINISTIC_SAMPLE, sample_rate),
        (MODE_IMPACT_PRIORITY, sample_rate),
    )
    export_policies = (EXPORT_HOLD_FOR_REVIEW, EXPORT_INCLUDE_UNVERIFIED)

    scenarios: list[dict[str, Any]] = []
    for mode, rate in mode_specs:
        for export_policy in export_policies:
            policy = VerificationBudgetPolicy(
                mode=mode,
                sample_rate=rate,
                unverified_export_policy=export_policy,
            )
            plan = plan_verification(
                claims,
                document_sha256=document_sha256,
                pipeline_revision=pipeline_revision,
                policy=policy,
            )
            outcomes = apply_verification_outcomes(plan, verdicts, policy)

            verified_count = sum(1 for d in outcomes if d.verification_status == STATUS_VERIFIED)
            rejected_count = sum(1 for d in outcomes if d.verification_status == STATUS_REJECTED)
            unverified_count = sum(1 for d in outcomes if d.verification_status == STATUS_UNVERIFIED_BUDGET)
            silently_promoted_count = sum(
                1
                for d in outcomes
                if not d.selected_for_llm and d.verification_status in {STATUS_VERIFIED, STATUS_REJECTED}
            )

            exported_dispositions = {EXPORT_VERIFIED, EXPORT_INCLUDE_UNVERIFIED}
            exported_tp = sum(
                1
                for d in outcomes
                if d.export_disposition in exported_dispositions and by_id[d.claim_id].is_true
            )
            exported_fp = sum(
                1
                for d in outcomes
                if d.export_disposition in exported_dispositions and not by_id[d.claim_id].is_true
            )
            held_or_lost_tp = sum(
                1
                for d in outcomes
                if d.export_disposition not in exported_dispositions and by_id[d.claim_id].is_true
            )
            unverified_tp = sum(
                1
                for d in outcomes
                if d.verification_status == STATUS_UNVERIFIED_BUDGET and by_id[d.claim_id].is_true
            )
            unverified_fp = sum(
                1
                for d in outcomes
                if d.verification_status == STATUS_UNVERIFIED_BUDGET and not by_id[d.claim_id].is_true
            )
            rejected_fp = sum(
                1
                for d in outcomes
                if d.verification_status == STATUS_REJECTED and not by_id[d.claim_id].is_true
            )

            precision = _safe_ratio(exported_tp, exported_tp + exported_fp)
            recall = _safe_ratio(exported_tp, total_true)
            f1 = _compute_f1(precision, recall)

            tokens_used = sum(by_id[d.claim_id].estimated_tokens for d in outcomes if d.selected_for_llm)
            latency_used_ms = sum(by_id[d.claim_id].estimated_latency_ms for d in outcomes if d.selected_for_llm)
            llm_calls_saved = total_claims - plan.selected_count
            tokens_saved = total_tokens - tokens_used
            latency_saved_ms = total_latency_ms - latency_used_ms

            scenarios.append(
                {
                    "mode": mode,
                    "sample_rate": float(rate),
                    "unverified_export_policy": export_policy,
                    "total_claims": total_claims,
                    "selected_count": plan.selected_count,
                    "verified_count": verified_count,
                    "rejected_count": rejected_count,
                    "unverified_count": unverified_count,
                    "silently_promoted_count": silently_promoted_count,
                    "exported_tp": exported_tp,
                    "false_positives_leaked": exported_fp,
                    "true_positives_held_or_lost": held_or_lost_tp,
                    "rejected_fp": rejected_fp,
                    "unverified_tp_count": unverified_tp,
                    "unverified_fp_count": unverified_fp,
                    "precision": precision,
                    "recall": recall,
                    "f1": f1,
                    "llm_calls_saved": llm_calls_saved,
                    "llm_calls_saved_pct": round(_safe_ratio(llm_calls_saved, total_claims) * 100.0, 2),
                    "estimated_tokens_total": total_tokens,
                    "estimated_tokens_used": tokens_used,
                    "estimated_tokens_saved": tokens_saved,
                    "estimated_tokens_saved_pct": round(_safe_ratio(tokens_saved, total_tokens) * 100.0, 2),
                    "estimated_latency_ms_total": total_latency_ms,
                    "estimated_latency_ms_used": latency_used_ms,
                    "estimated_latency_ms_saved": latency_saved_ms,
                    "estimated_latency_ms_saved_pct": round(
                        _safe_ratio(latency_saved_ms, total_latency_ms) * 100.0, 2
                    ),
                }
            )

    return {
        "issue": 668,
        "is_real_llm": False,
        "source": "synthetic_offline_fixture",
        "default_mode": MODE_FULL,
        "baseline_mode": MODE_FULL,
        "document_sha256": document_sha256,
        "pipeline_revision": pipeline_revision,
        "sample_rate": float(sample_rate),
        "fixture_count": total_claims,
        "total_true_claims": total_true,
        "total_false_claims": total_false,
        "scenarios": scenarios,
        "notes": [
            "Synthetic offline fixture suite only; no real LLM calls were executed.",
            "MODE_FULL remains the default pending real-LLM bundle measurement on dev and in-house sets.",
            "silently_promoted_count must remain 0 in every mode and export policy.",
        ],
    }


def render_evaluation_markdown(report: Mapping[str, Any]) -> str:
    """Render an offline verification-budget evaluation report as Markdown."""
    lines = [
        "# Offline Verification Budget Comparison (#668)",
        "",
        f"- **Source**: `{report['source']}` (`is_real_llm={report['is_real_llm']}`)",
        f"- **Default mode**: `{report['default_mode']}`",
        (
            f"- **Fixture claims**: {report['fixture_count']} "
            f"({report['total_true_claims']} true, {report['total_false_claims']} false)"
        ),
        f"- **Economic mode sample rate**: {report['sample_rate']:.2f}",
        f"- **Document SHA-256**: `{report['document_sha256']}`",
        f"- **Pipeline revision**: `{report['pipeline_revision']}`",
        "",
        "> Synthetic offline evaluation only. Do not interpret these numbers as real-LLM",
        "> precision/recall on AnnoCTR dev or the in-house gold set.",
        "",
        "## Quality and Safety Comparison",
        "",
        "| Mode | Export Policy | Selected | Unverified | Silent Promos | P | R | F1 | FP Leaked | TP Held/Lost |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report["scenarios"]:
        lines.append(
            f"| `{row['mode']}` | `{row['unverified_export_policy']}` | "
            f"{row['selected_count']}/{row['total_claims']} | {row['unverified_count']} | "
            f"{row['silently_promoted_count']} | {row['precision']:.4f} | {row['recall']:.4f} | "
            f"{row['f1']:.4f} | {row['false_positives_leaked']} | {row['true_positives_held_or_lost']} |"
        )

    lines.extend(
        [
            "",
            "## Cost Savings and Unverified Breakdown",
            "",
            "| Mode | Export Policy | Calls Saved | Tokens Saved | Latency Saved | Unverified TP | Unverified FP |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in report["scenarios"]:
        lines.append(
            f"| `{row['mode']}` | `{row['unverified_export_policy']}` | "
            f"{row['llm_calls_saved']} ({row['llm_calls_saved_pct']:.1f}%) | "
            f"{row['estimated_tokens_saved']} ({row['estimated_tokens_saved_pct']:.1f}%) | "
            f"{row['estimated_latency_ms_saved']} ms ({row['estimated_latency_ms_saved_pct']:.1f}%) | "
            f"{row['unverified_tp_count']} | {row['unverified_fp_count']} |"
        )

    lines.append("")
    return "\n".join(lines)
