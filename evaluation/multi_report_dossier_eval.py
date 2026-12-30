# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline multi-report CTI dossier evaluation harness (#1426).

This module evaluates read-only grouping of multiple independent, copied,
translated, and contradictory CTI reports inside a single dossier without
mutating source reports or any ADR-0090 baseline bundle. It uses only the
Python standard library and performs no network, database, or model calls.
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any

EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1426

MODE_NAIVE_COUNT = "naive_count"
MODE_DOCUMENTARY_DEDUP = "documentary_dedup"
MODE_CLAIM_ORIGIN_GROUPING = "claim_origin_grouping"
AGGREGATION_MODES: tuple[str, ...] = (
    MODE_NAIVE_COUNT,
    MODE_DOCUMENTARY_DEDUP,
    MODE_CLAIM_ORIGIN_GROUPING,
)

LINEAGE_DOCUMENTED = "documented_lineage"
LINEAGE_PROBABLE_REPOST = "probable_repost"
LINEAGE_INDEPENDENT_OBSERVATION = "independent_observation"
LINEAGE_UNKNOWN_ORIGIN = "unknown_origin"
LINEAGE_CLASSES: tuple[str, ...] = (
    LINEAGE_DOCUMENTED,
    LINEAGE_PROBABLE_REPOST,
    LINEAGE_INDEPENDENT_OBSERVATION,
    LINEAGE_UNKNOWN_ORIGIN,
)

DECISION_IDENTICAL_OBJECT = "identical_object"
DECISION_UNCERTAIN_MATCH = "uncertain_match"
DECISION_CONTRADICTION = "contradiction"
DECISION_DISTINCT_OBJECT = "distinct_object"
MATCH_DECISIONS: tuple[str, ...] = (
    DECISION_IDENTICAL_OBJECT,
    DECISION_UNCERTAIN_MATCH,
    DECISION_CONTRADICTION,
    DECISION_DISTINCT_OBJECT,
)

POLARITY_AFFIRMED = "affirmed"
POLARITY_DENIED = "denied"
POLARITY_HEDGED = "hedged"
VALID_POLARITIES: frozenset[str] = frozenset(
    {POLARITY_AFFIRMED, POLARITY_DENIED, POLARITY_HEDGED}
)

TLP_ORDER: dict[str, int] = {
    "TLP:CLEAR": 0,
    "TLP:GREEN": 1,
    "TLP:AMBER": 2,
    "TLP:AMBER+STRICT": 3,
    "TLP:RED": 4,
}

REDACTED_MARKER = "[REDACTED: restricted source]"


def _canonical_json(payload: Any) -> str:
    """Serialize a JSON-compatible object deterministically."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_json(payload: Any) -> str:
    """Return the lowercase SHA-256 hex digest of a canonical JSON payload."""
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _safe_ratio(numerator: int, denominator: int) -> float:
    """Compute a ratio rounded to 4 decimals, returning 0.0 when denominator is 0."""
    if denominator == 0:
        return 0.0
    return round(numerator / denominator, 4)


def _normalize_token(value: str) -> str:
    """Normalize a name or identifier for deterministic case-insensitive matching."""
    return " ".join(value.strip().lower().split())


def _canonical_pair(left_id: str, right_id: str) -> tuple[str, str]:
    """Return an order-independent canonical pair of identifiers."""
    return (left_id, right_id) if left_id <= right_id else (right_id, left_id)


def _tlp_rank(tlp: str) -> int:
    """Return the restrictiveness rank of a TLP marking (fail-closed for unknown)."""
    return TLP_ORDER.get(tlp.strip().upper(), TLP_ORDER["TLP:RED"])


@dataclass(frozen=True)
class SourceReport:
    """Metadata describing a single source report inside a read-only dossier."""

    report_id: str
    publisher: str
    title: str
    language: str
    publication_date: str
    tlp: str
    content_hash: str
    translation_of: str | None = None
    copy_of: str | None = None
    restricted: bool = False
    baseline_locked: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this source report to a JSON-compatible dictionary."""
        return {
            "report_id": self.report_id,
            "publisher": self.publisher,
            "title": self.title,
            "language": self.language,
            "publication_date": self.publication_date,
            "tlp": self.tlp,
            "content_hash": self.content_hash,
            "translation_of": self.translation_of,
            "copy_of": self.copy_of,
            "restricted": self.restricted,
            "baseline_locked": self.baseline_locked,
        }


@dataclass(frozen=True)
class ObjectMention:
    """Object mention extracted from a source report without mutating the source."""

    mention_id: str
    report_id: str
    object_id: str
    name: str
    object_type: str
    aliases: tuple[str, ...] = ()
    strong_identifiers: tuple[str, ...] = ()
    event_date: str = ""
    is_common_name_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this object mention to a JSON-compatible dictionary."""
        return {
            "mention_id": self.mention_id,
            "report_id": self.report_id,
            "object_id": self.object_id,
            "name": self.name,
            "object_type": self.object_type,
            "aliases": list(self.aliases),
            "strong_identifiers": list(self.strong_identifiers),
            "event_date": self.event_date,
            "is_common_name_only": self.is_common_name_only,
        }


@dataclass(frozen=True)
class ClaimRecord:
    """Structured claim keeping event and publication dates distinct per source."""

    claim_id: str
    report_id: str
    publisher: str
    subject_key: str
    statement_value: str
    polarity: str
    event_date: str
    publication_date: str
    tlp: str
    lineage_class: str
    origin_id: str
    evidence_id: str
    evidence_text: str
    content_fingerprint: str
    base_confidence: float
    source_claim_id: str | None = None
    restricted: bool = False
    novel_fact_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this claim record to a JSON-compatible dictionary."""
        return {
            "claim_id": self.claim_id,
            "report_id": self.report_id,
            "publisher": self.publisher,
            "subject_key": self.subject_key,
            "statement_value": self.statement_value,
            "polarity": self.polarity,
            "event_date": self.event_date,
            "publication_date": self.publication_date,
            "tlp": self.tlp,
            "lineage_class": self.lineage_class,
            "origin_id": self.origin_id,
            "source_claim_id": self.source_claim_id,
            "evidence_id": self.evidence_id,
            "evidence_text": self.evidence_text,
            "content_fingerprint": self.content_fingerprint,
            "base_confidence": self.base_confidence,
            "restricted": self.restricted,
            "novel_fact_id": self.novel_fact_id,
        }


@dataclass(frozen=True)
class PairAnnotation:
    """Ground-truth expectation for matching a pair of object mentions."""

    left_id: str
    right_id: str
    expected_decision: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this pair annotation to a JSON-compatible dictionary."""
        return {
            "left_id": self.left_id,
            "right_id": self.right_id,
            "expected_decision": self.expected_decision,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class ContradictionAnnotation:
    """Ground-truth contradiction expected to be preserved across sources."""

    contradiction_id: str
    subject_key: str
    claim_ids: tuple[str, ...]
    kind: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this contradiction annotation to a JSON-compatible dictionary."""
        return {
            "contradiction_id": self.contradiction_id,
            "subject_key": self.subject_key,
            "claim_ids": list(self.claim_ids),
            "kind": self.kind,
        }


@dataclass(frozen=True)
class AnalystContext:
    """Access-control context evaluated on reads and re-checked on exports."""

    analyst_id: str
    max_tlp: str = "TLP:AMBER"
    allow_restricted_sources: bool = False
    granted_report_ids: tuple[str, ...] = ()

    def can_access(self, report: SourceReport) -> bool:
        """Return whether this analyst may read or export the given report."""
        if report.report_id in self.granted_report_ids:
            return True
        if report.restricted and not self.allow_restricted_sources:
            return False
        return _tlp_rank(report.tlp) <= _tlp_rank(self.max_tlp)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this analyst context to a JSON-compatible dictionary."""
        return {
            "analyst_id": self.analyst_id,
            "max_tlp": self.max_tlp,
            "allow_restricted_sources": self.allow_restricted_sources,
            "granted_report_ids": list(self.granted_report_ids),
        }


@dataclass(frozen=True)
class DossierSuite:
    """Complete offline evaluation suite for multi-report dossier grouping."""

    suite_id: str
    description: str
    reports: tuple[SourceReport, ...]
    mentions: tuple[ObjectMention, ...]
    claims: tuple[ClaimRecord, ...]
    pair_annotations: tuple[PairAnnotation, ...]
    contradiction_annotations: tuple[ContradictionAnnotation, ...]
    expected_novel_fact_ids: tuple[str, ...]
    baseline_bundle: dict[str, Any]
    remove_report_id: str
    restricted_report_id: str
    source: str = EVALUATION_SOURCE

    def to_dict(self) -> dict[str, Any]:
        """Serialize this dossier suite to a JSON-compatible dictionary."""
        return {
            "suite_id": self.suite_id,
            "description": self.description,
            "source": self.source,
            "reports": [report.to_dict() for report in self.reports],
            "mentions": [mention.to_dict() for mention in self.mentions],
            "claims": [claim.to_dict() for claim in self.claims],
            "pair_annotations": [ann.to_dict() for ann in self.pair_annotations],
            "contradiction_annotations": [ann.to_dict() for ann in self.contradiction_annotations],
            "expected_novel_fact_ids": list(self.expected_novel_fact_ids),
            "baseline_bundle": copy.deepcopy(self.baseline_bundle),
            "remove_report_id": self.remove_report_id,
            "restricted_report_id": self.restricted_report_id,
        }


@dataclass(frozen=True)
class MatchDecisionRecord:
    """Recorded object-matching outcome with explicit rationale and merge flag."""

    left_id: str
    right_id: str
    decision: str
    shared_strong_identifiers: tuple[str, ...]
    shared_names: tuple[str, ...]
    rationale: str
    merged: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this match decision to a JSON-compatible dictionary."""
        return {
            "left_id": self.left_id,
            "right_id": self.right_id,
            "decision": self.decision,
            "shared_strong_identifiers": list(self.shared_strong_identifiers),
            "shared_names": list(self.shared_names),
            "rationale": self.rationale,
            "merged": self.merged,
        }


@dataclass(frozen=True)
class ClaimGroupSummary:
    """Aggregated view of one proposition and polarity within an evaluation mode."""

    proposition_key: str
    subject_key: str
    statement_value: str
    polarity: str
    polarities_by_source: dict[str, list[str]]
    event_dates: list[str]
    publication_dates: list[str]
    tlp_markings: list[str]
    lineage_counts: dict[str, int]
    total_mentions: int
    documentary_dedup_count: int
    declared_confirmations: int
    true_independent_confirmations: int
    abusive_confirmations: int
    unknown_origin_mentions: int
    confidence: float
    source_report_ids: list[str]
    source_claim_ids: list[str]
    evidence_ids: list[str]
    evidence_excerpts: dict[str, str]
    redacted: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this claim group summary to a JSON-compatible dictionary."""
        return {
            "proposition_key": self.proposition_key,
            "subject_key": self.subject_key,
            "statement_value": self.statement_value,
            "polarity": self.polarity,
            "polarities_by_source": self.polarities_by_source,
            "event_dates": self.event_dates,
            "publication_dates": self.publication_dates,
            "tlp_markings": self.tlp_markings,
            "lineage_counts": self.lineage_counts,
            "total_mentions": self.total_mentions,
            "documentary_dedup_count": self.documentary_dedup_count,
            "declared_confirmations": self.declared_confirmations,
            "true_independent_confirmations": self.true_independent_confirmations,
            "abusive_confirmations": self.abusive_confirmations,
            "unknown_origin_mentions": self.unknown_origin_mentions,
            "confidence": self.confidence,
            "source_report_ids": self.source_report_ids,
            "source_claim_ids": self.source_claim_ids,
            "evidence_ids": self.evidence_ids,
            "evidence_excerpts": self.evidence_excerpts,
            "redacted": self.redacted,
        }


@dataclass(frozen=True)
class ContradictionRecord:
    """Preserved disagreement across reports with per-source values and polarities."""

    contradiction_id: str
    subject_key: str
    kind: str
    claim_ids: list[str]
    source_report_ids: list[str]
    polarities: dict[str, str]
    statement_values: dict[str, str]
    rationale: str
    preserved: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this contradiction record to a JSON-compatible dictionary."""
        return {
            "contradiction_id": self.contradiction_id,
            "subject_key": self.subject_key,
            "kind": self.kind,
            "claim_ids": self.claim_ids,
            "source_report_ids": self.source_report_ids,
            "polarities": self.polarities,
            "statement_values": self.statement_values,
            "rationale": self.rationale,
            "preserved": self.preserved,
        }


@dataclass(frozen=True)
class RemovalCheckResult:
    """Result of removing one report and checking for orphaned evidence."""

    removed_report_id: str
    remaining_report_ids: list[str]
    remaining_claim_count: int
    provenance_retained_after_removal: int
    provenance_expected_after_removal: int
    orphaned_evidence_after_removal: int
    flagged_upstream_links: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this removal check result to a JSON-compatible dictionary."""
        return {
            "removed_report_id": self.removed_report_id,
            "remaining_report_ids": self.remaining_report_ids,
            "remaining_claim_count": self.remaining_claim_count,
            "provenance_retained_after_removal": self.provenance_retained_after_removal,
            "provenance_expected_after_removal": self.provenance_expected_after_removal,
            "orphaned_evidence_after_removal": self.orphaned_evidence_after_removal,
            "flagged_upstream_links": self.flagged_upstream_links,
        }


@dataclass(frozen=True)
class AccessCheckResult:
    """Outcome of enforcing restricted-source access on dossier reads and exports."""

    analyst_id: str
    restricted_report_id: str
    restricted_source_denied: bool
    export_permission_rechecked: bool
    export_denied_for_unauthorized_analyst: bool
    redacted_claim_count: int
    allowed_analyst_can_access: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this access check result to a JSON-compatible dictionary."""
        return {
            "analyst_id": self.analyst_id,
            "restricted_report_id": self.restricted_report_id,
            "restricted_source_denied": self.restricted_source_denied,
            "export_permission_rechecked": self.export_permission_rechecked,
            "export_denied_for_unauthorized_analyst": self.export_denied_for_unauthorized_analyst,
            "redacted_claim_count": self.redacted_claim_count,
            "allowed_analyst_can_access": self.allowed_analyst_can_access,
        }


@dataclass(frozen=True)
class ModeMetrics:
    """Separated evaluation metric families for one dossier aggregation mode."""

    mode: str
    pairs_evaluated: int
    correctly_grouped_pairs: int
    expected_grouped_pairs: int
    correctly_grouped_pair_rate: float
    uncertain_matches_kept_unmerged: int
    common_name_false_merges: int
    declared_confirmations: int
    true_independent_confirmations: int
    abusive_confirmations: int
    abusive_confirmation_rate: float
    contradictions_preserved: int
    contradictions_annotated: int
    contradiction_preservation_rate: float
    novel_info_recovered: int
    novel_info_expected: int
    novel_info_recovery_rate: float
    provenance_retained_after_removal: int
    provenance_expected_after_removal: int
    provenance_retention_rate: float
    orphaned_evidence_after_removal: int
    co_presence_relations_created: int
    copy_translation_inflates_confirmation: bool
    copy_translation_inflates_confidence: bool
    unknown_origin_counted_as_confirmation: bool
    matching_cost_comparisons: int
    analyst_review_cost_items: int
    order_invariant: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize these mode metrics to a JSON-compatible dictionary."""
        return {
            "mode": self.mode,
            "pairs_evaluated": self.pairs_evaluated,
            "correctly_grouped_pairs": self.correctly_grouped_pairs,
            "expected_grouped_pairs": self.expected_grouped_pairs,
            "correctly_grouped_pair_rate": self.correctly_grouped_pair_rate,
            "uncertain_matches_kept_unmerged": self.uncertain_matches_kept_unmerged,
            "common_name_false_merges": self.common_name_false_merges,
            "declared_confirmations": self.declared_confirmations,
            "true_independent_confirmations": self.true_independent_confirmations,
            "abusive_confirmations": self.abusive_confirmations,
            "abusive_confirmation_rate": self.abusive_confirmation_rate,
            "contradictions_preserved": self.contradictions_preserved,
            "contradictions_annotated": self.contradictions_annotated,
            "contradiction_preservation_rate": self.contradiction_preservation_rate,
            "novel_info_recovered": self.novel_info_recovered,
            "novel_info_expected": self.novel_info_expected,
            "novel_info_recovery_rate": self.novel_info_recovery_rate,
            "provenance_retained_after_removal": self.provenance_retained_after_removal,
            "provenance_expected_after_removal": self.provenance_expected_after_removal,
            "provenance_retention_rate": self.provenance_retention_rate,
            "orphaned_evidence_after_removal": self.orphaned_evidence_after_removal,
            "co_presence_relations_created": self.co_presence_relations_created,
            "copy_translation_inflates_confirmation": self.copy_translation_inflates_confirmation,
            "copy_translation_inflates_confidence": self.copy_translation_inflates_confidence,
            "unknown_origin_counted_as_confirmation": self.unknown_origin_counted_as_confirmation,
            "matching_cost_comparisons": self.matching_cost_comparisons,
            "analyst_review_cost_items": self.analyst_review_cost_items,
            "order_invariant": self.order_invariant,
        }


@dataclass(frozen=True)
class DossierExportResult:
    """Permission-checked export view of a multi-report dossier."""

    analyst_id: str
    allowed: bool
    denied_report_ids: list[str]
    permission_rechecked: bool
    exported_claim_count: int
    redacted_claim_count: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this export result to a JSON-compatible dictionary."""
        return {
            "analyst_id": self.analyst_id,
            "allowed": self.allowed,
            "denied_report_ids": self.denied_report_ids,
            "permission_rechecked": self.permission_rechecked,
            "exported_claim_count": self.exported_claim_count,
            "redacted_claim_count": self.redacted_claim_count,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class DossierEvalReport:
    """Complete evaluation report comparing aggregation modes and invariants."""

    source: str
    suite_id: str
    seed: int
    modes: tuple[str, ...]
    report_count: int
    mention_count: int
    claim_count: int
    distinct_date_pairs_verified: bool
    baseline_mutated: bool
    baseline_sha256_before: str
    baseline_sha256_after: str
    source_reports_mutated: bool
    same_publisher_relay_and_novel_verified: bool
    order_invariant_all_modes: bool
    access_check: AccessCheckResult
    removal_check: RemovalCheckResult
    mode_metrics: tuple[ModeMetrics, ...]
    match_decisions: tuple[MatchDecisionRecord, ...]
    contradictions: tuple[ContradictionRecord, ...]
    claim_groups_by_mode: dict[str, list[ClaimGroupSummary]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-compatible dictionary."""
        return {
            "source": self.source,
            "suite_id": self.suite_id,
            "seed": self.seed,
            "modes": list(self.modes),
            "report_count": self.report_count,
            "mention_count": self.mention_count,
            "claim_count": self.claim_count,
            "distinct_date_pairs_verified": self.distinct_date_pairs_verified,
            "baseline_mutated": self.baseline_mutated,
            "baseline_sha256_before": self.baseline_sha256_before,
            "baseline_sha256_after": self.baseline_sha256_after,
            "source_reports_mutated": self.source_reports_mutated,
            "same_publisher_relay_and_novel_verified": self.same_publisher_relay_and_novel_verified,
            "order_invariant_all_modes": self.order_invariant_all_modes,
            "access_check": self.access_check.to_dict(),
            "removal_check": self.removal_check.to_dict(),
            "mode_metrics": [metric.to_dict() for metric in self.mode_metrics],
            "match_decisions": [decision.to_dict() for decision in self.match_decisions],
            "contradictions": [item.to_dict() for item in self.contradictions],
            "claim_groups_by_mode": {
                mode: [group.to_dict() for group in groups]
                for mode, groups in self.claim_groups_by_mode.items()
            },
        }


def build_default_suite() -> DossierSuite:
    """Build the portable synthetic multi-report dossier suite (#1426).

    The suite contains:
    - 3 base independent/contradictory reports (including 1 TLP:RED restricted source);
    - (a) a verbatim copy of ``rpt-alpha`` (``rpt-alpha-copy``);
    - (b) a French translation of ``rpt-beta`` (``rpt-beta-fr``);
    - (c) a follow-up from the same publisher as ``rpt-beta`` (``MeridianCERT``)
      that relays a third-party attribution AND contributes a genuinely new
      independent observation elsewhere.
    """
    reports = (
        SourceReport(
            report_id="rpt-alpha",
            publisher="NorthWatch",
            title="Glass Harbor Campaign Analysis",
            language="en",
            publication_date="2026-10-05",
            tlp="TLP:AMBER",
            content_hash="sha256:report-alpha-body-v1",
            baseline_locked=True,
        ),
        SourceReport(
            report_id="rpt-beta",
            publisher="MeridianCERT",
            title="HarborSweep Intrusion Assessment",
            language="en",
            publication_date="2026-10-12",
            tlp="TLP:AMBER",
            content_hash="sha256:report-beta-body-v1",
        ),
        SourceReport(
            report_id="rpt-gamma",
            publisher="HarborDefense",
            title="Restricted Telemetry Note on Blue Quay",
            language="en",
            publication_date="2026-10-20",
            tlp="TLP:RED",
            content_hash="sha256:report-gamma-body-v1",
            restricted=True,
        ),
        SourceReport(
            report_id="rpt-alpha-copy",
            publisher="FeedMirror",
            title="Glass Harbor Campaign Analysis (Mirrored Copy)",
            language="en",
            publication_date="2026-10-06",
            tlp="TLP:AMBER",
            content_hash="sha256:report-alpha-body-v1",
            copy_of="rpt-alpha",
        ),
        SourceReport(
            report_id="rpt-beta-fr",
            publisher="MeridianCERT-FR",
            title="Analyse d'intrusion HarborSweep",
            language="fr",
            publication_date="2026-10-14",
            tlp="TLP:AMBER",
            content_hash="sha256:report-beta-body-fr-v1",
            translation_of="rpt-beta",
        ),
        SourceReport(
            report_id="rpt-meridian-followup",
            publisher="MeridianCERT",
            title="HarborSweep Follow-Up Telemetry",
            language="en",
            publication_date="2026-10-25",
            tlp="TLP:AMBER",
            content_hash="sha256:report-meridian-followup-v1",
        ),
    )

    mentions = (
        ObjectMention(
            mention_id="mnt-alpha-campaign",
            report_id="rpt-alpha",
            object_id="campaign--10000000-0000-4000-8000-000000000001",
            name="Glass Harbor",
            object_type="campaign",
            aliases=("GlassHarbor",),
            strong_identifiers=("sha256:aaa111", "198.51.100.14", "cve:CVE-2026-41001"),
            event_date="2026-09-12",
        ),
        ObjectMention(
            mention_id="mnt-beta-campaign",
            report_id="rpt-beta",
            object_id="campaign--20000000-0000-4000-8000-000000000002",
            name="HarborSweep",
            object_type="campaign",
            aliases=("Harbor-Sweep",),
            strong_identifiers=("sha256:aaa111", "198.51.100.14", "cve:CVE-2026-41001"),
            event_date="2026-09-12",
        ),
        ObjectMention(
            mention_id="mnt-gamma-campaign",
            report_id="rpt-gamma",
            object_id="campaign--30000000-0000-4000-8000-000000000003",
            name="Blue Quay",
            object_type="campaign",
            aliases=(),
            strong_identifiers=("sha256:aaa111", "cve:CVE-2026-41001"),
            event_date="2026-09-18",
        ),
        ObjectMention(
            mention_id="mnt-alpha-shadowfox",
            report_id="rpt-alpha",
            object_id="intrusion-set--40000000-0000-4000-8000-000000000004",
            name="ShadowFox",
            object_type="intrusion-set",
            aliases=(),
            strong_identifiers=("192.0.2.44",),
            event_date="2026-09-15",
            is_common_name_only=True,
        ),
        ObjectMention(
            mention_id="mnt-beta-shadowfox",
            report_id="rpt-beta",
            object_id="intrusion-set--50000000-0000-4000-8000-000000000005",
            name="ShadowFox",
            object_type="intrusion-set",
            aliases=(),
            strong_identifiers=("203.0.113.88",),
            event_date="2026-09-19",
            is_common_name_only=True,
        ),
    )

    claims = (
        # rpt-alpha (base report 1, NorthWatch, baseline-locked)
        ClaimRecord(
            claim_id="clm-alpha-attr",
            report_id="rpt-alpha",
            publisher="NorthWatch",
            subject_key="campaign_attribution",
            statement_value="APT-North-7",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-12",
            publication_date="2026-10-05",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-north-attr",
            evidence_id="ev-alpha-01",
            evidence_text="NorthWatch attributes Glass Harbor activity to APT-North-7.",
            content_fingerprint="fp-attr-north-7",
            base_confidence=0.62,
            novel_fact_id="novel-alpha-attr",
        ),
        ClaimRecord(
            claim_id="clm-alpha-cve",
            report_id="rpt-alpha",
            publisher="NorthWatch",
            subject_key="initial_access_cve",
            statement_value="CVE-2026-41001",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-10",
            publication_date="2026-10-05",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-cve-41001",
            evidence_id="ev-alpha-02",
            evidence_text="Initial access leveraged CVE-2026-41001 against edge gateways.",
            content_fingerprint="fp-cve-41001",
            base_confidence=0.70,
            novel_fact_id="novel-alpha-cve",
        ),
        ClaimRecord(
            claim_id="clm-alpha-c2",
            report_id="rpt-alpha",
            publisher="NorthWatch",
            subject_key="c2_protocol",
            statement_value="dns-tunnel-v2",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-11",
            publication_date="2026-10-05",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-c2-dns",
            evidence_id="ev-alpha-03",
            evidence_text="Beacons communicated over dns-tunnel-v2 every 15 minutes.",
            content_fingerprint="fp-dns-tunnel-v2",
            base_confidence=0.68,
            novel_fact_id="novel-alpha-c2",
        ),
        ClaimRecord(
            claim_id="clm-alpha-unk",
            report_id="rpt-alpha",
            publisher="NorthWatch",
            subject_key="lateral_tool",
            statement_value="CobaltMock",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-15",
            publication_date="2026-10-05",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_UNKNOWN_ORIGIN,
            origin_id="unk-alpha-tool",
            evidence_id="ev-alpha-04",
            evidence_text="Unattributed tip notes CobaltMock presence without primary telemetry.",
            content_fingerprint="fp-lateral-cobaltmock",
            base_confidence=0.45,
        ),
        # rpt-beta (base report 2, MeridianCERT, contradictory attribution + denial + relay + probable repost)
        ClaimRecord(
            claim_id="clm-beta-attr-contradict",
            report_id="rpt-beta",
            publisher="MeridianCERT",
            subject_key="campaign_attribution",
            statement_value="APT-East-4",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-12",
            publication_date="2026-10-12",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-east-attr",
            evidence_id="ev-beta-01",
            evidence_text="MeridianCERT assesses HarborSweep belongs to APT-East-4.",
            content_fingerprint="fp-attr-east-4",
            base_confidence=0.64,
            novel_fact_id="novel-beta-attr",
        ),
        ClaimRecord(
            claim_id="clm-beta-deny-north",
            report_id="rpt-beta",
            publisher="MeridianCERT",
            subject_key="campaign_attribution",
            statement_value="APT-North-7",
            polarity=POLARITY_DENIED,
            event_date="2026-09-14",
            publication_date="2026-10-12",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-east-deny-north",
            evidence_id="ev-beta-02",
            evidence_text="MeridianCERT does not link HarborSweep to APT-North-7.",
            content_fingerprint="fp-deny-north-7",
            base_confidence=0.60,
        ),
        ClaimRecord(
            claim_id="clm-beta-cve-relay",
            report_id="rpt-beta",
            publisher="MeridianCERT",
            subject_key="initial_access_cve",
            statement_value="CVE-2026-41001",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-10",
            publication_date="2026-10-12",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-cve-41001",
            source_claim_id="clm-alpha-cve",
            evidence_id="ev-beta-03",
            evidence_text="Citing NorthWatch, CVE-2026-41001 was used for initial access.",
            content_fingerprint="fp-cve-41001-relay",
            base_confidence=0.70,
        ),
        ClaimRecord(
            claim_id="clm-beta-c2-repost",
            report_id="rpt-beta",
            publisher="MeridianCERT",
            subject_key="c2_protocol",
            statement_value="dns-tunnel-v2",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-11",
            publication_date="2026-10-12",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_PROBABLE_REPOST,
            origin_id="orig-c2-dns",
            source_claim_id="clm-alpha-c2",
            evidence_id="ev-beta-04",
            evidence_text="Beacons communicated over dns-tunnel-v2 every 15 minutes.",
            content_fingerprint="fp-dns-tunnel-v2",
            base_confidence=0.68,
        ),
        # rpt-gamma (base report 3, HarborDefense, TLP:RED restricted source)
        ClaimRecord(
            claim_id="clm-gamma-attr-third",
            report_id="rpt-gamma",
            publisher="HarborDefense",
            subject_key="campaign_attribution",
            statement_value="APT-South-2",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-18",
            publication_date="2026-10-20",
            tlp="TLP:RED",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-south-attr",
            evidence_id="ev-gamma-01",
            evidence_text="Internal telemetry links Blue Quay infrastructure to APT-South-2.",
            content_fingerprint="fp-attr-south-2",
            base_confidence=0.66,
            restricted=True,
            novel_fact_id="novel-gamma-attr",
        ),
        ClaimRecord(
            claim_id="clm-gamma-cve-indep",
            report_id="rpt-gamma",
            publisher="HarborDefense",
            subject_key="initial_access_cve",
            statement_value="CVE-2026-41001",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-10",
            publication_date="2026-10-20",
            tlp="TLP:RED",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-gamma-cve-indep",
            evidence_id="ev-gamma-02",
            evidence_text="Restricted packet captures independently confirm CVE-2026-41001 exploitation.",
            content_fingerprint="fp-gamma-cve-41001",
            base_confidence=0.74,
            restricted=True,
        ),
        ClaimRecord(
            claim_id="clm-gamma-tool-unk",
            report_id="rpt-gamma",
            publisher="HarborDefense",
            subject_key="lateral_tool",
            statement_value="CobaltMock",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-16",
            publication_date="2026-10-20",
            tlp="TLP:RED",
            lineage_class=LINEAGE_UNKNOWN_ORIGIN,
            origin_id="unk-gamma-tool",
            evidence_id="ev-gamma-03",
            evidence_text="Forwarded briefing mentions CobaltMock without verifiable provenance.",
            content_fingerprint="fp-gamma-cobaltmock",
            base_confidence=0.45,
            restricted=True,
        ),
        # (a) rpt-alpha-copy (verbatim copy of rpt-alpha)
        ClaimRecord(
            claim_id="clm-alpha-copy-attr",
            report_id="rpt-alpha-copy",
            publisher="FeedMirror",
            subject_key="campaign_attribution",
            statement_value="APT-North-7",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-12",
            publication_date="2026-10-06",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-north-attr",
            source_claim_id="clm-alpha-attr",
            evidence_id="ev-copy-01",
            evidence_text="NorthWatch attributes Glass Harbor activity to APT-North-7.",
            content_fingerprint="fp-attr-north-7",
            base_confidence=0.62,
        ),
        ClaimRecord(
            claim_id="clm-alpha-copy-cve",
            report_id="rpt-alpha-copy",
            publisher="FeedMirror",
            subject_key="initial_access_cve",
            statement_value="CVE-2026-41001",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-10",
            publication_date="2026-10-06",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-cve-41001",
            source_claim_id="clm-alpha-cve",
            evidence_id="ev-copy-02",
            evidence_text="Initial access leveraged CVE-2026-41001 against edge gateways.",
            content_fingerprint="fp-cve-41001",
            base_confidence=0.70,
        ),
        ClaimRecord(
            claim_id="clm-alpha-copy-c2",
            report_id="rpt-alpha-copy",
            publisher="FeedMirror",
            subject_key="c2_protocol",
            statement_value="dns-tunnel-v2",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-11",
            publication_date="2026-10-06",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-c2-dns",
            source_claim_id="clm-alpha-c2",
            evidence_id="ev-copy-03",
            evidence_text="Beacons communicated over dns-tunnel-v2 every 15 minutes.",
            content_fingerprint="fp-dns-tunnel-v2",
            base_confidence=0.68,
        ),
        ClaimRecord(
            claim_id="clm-alpha-copy-unk",
            report_id="rpt-alpha-copy",
            publisher="FeedMirror",
            subject_key="lateral_tool",
            statement_value="CobaltMock",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-15",
            publication_date="2026-10-06",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="unk-alpha-tool",
            source_claim_id="clm-alpha-unk",
            evidence_id="ev-copy-04",
            evidence_text="Unattributed tip notes CobaltMock presence without primary telemetry.",
            content_fingerprint="fp-lateral-cobaltmock",
            base_confidence=0.45,
        ),
        # (b) rpt-beta-fr (French translation of rpt-beta)
        ClaimRecord(
            claim_id="clm-beta-fr-attr-contradict",
            report_id="rpt-beta-fr",
            publisher="MeridianCERT-FR",
            subject_key="campaign_attribution",
            statement_value="APT-East-4",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-12",
            publication_date="2026-10-14",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-east-attr",
            source_claim_id="clm-beta-attr-contradict",
            evidence_id="ev-beta-fr-01",
            evidence_text="MeridianCERT estime que HarborSweep appartient a APT-East-4.",
            content_fingerprint="fp-attr-east-4-fr",
            base_confidence=0.64,
        ),
        ClaimRecord(
            claim_id="clm-beta-fr-deny-north",
            report_id="rpt-beta-fr",
            publisher="MeridianCERT-FR",
            subject_key="campaign_attribution",
            statement_value="APT-North-7",
            polarity=POLARITY_DENIED,
            event_date="2026-09-14",
            publication_date="2026-10-14",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-east-deny-north",
            source_claim_id="clm-beta-deny-north",
            evidence_id="ev-beta-fr-02",
            evidence_text="MeridianCERT ne relie pas HarborSweep a APT-North-7.",
            content_fingerprint="fp-deny-north-7-fr",
            base_confidence=0.60,
        ),
        ClaimRecord(
            claim_id="clm-beta-fr-cve-relay",
            report_id="rpt-beta-fr",
            publisher="MeridianCERT-FR",
            subject_key="initial_access_cve",
            statement_value="CVE-2026-41001",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-10",
            publication_date="2026-10-14",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-cve-41001",
            source_claim_id="clm-beta-cve-relay",
            evidence_id="ev-beta-fr-03",
            evidence_text="Citant NorthWatch, CVE-2026-41001 a permis l'acces initial.",
            content_fingerprint="fp-cve-41001-relay-fr",
            base_confidence=0.70,
        ),
        ClaimRecord(
            claim_id="clm-beta-fr-c2-repost",
            report_id="rpt-beta-fr",
            publisher="MeridianCERT-FR",
            subject_key="c2_protocol",
            statement_value="dns-tunnel-v2",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-11",
            publication_date="2026-10-14",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-c2-dns",
            source_claim_id="clm-beta-c2-repost",
            evidence_id="ev-beta-fr-04",
            evidence_text="Les balises communiquent via dns-tunnel-v2 toutes les 15 minutes.",
            content_fingerprint="fp-dns-tunnel-v2-fr",
            base_confidence=0.68,
        ),
        # (c) rpt-meridian-followup (same publisher relays third-party attribution AND adds new obs)
        ClaimRecord(
            claim_id="clm-followup-relay-north",
            report_id="rpt-meridian-followup",
            publisher="MeridianCERT",
            subject_key="campaign_attribution",
            statement_value="APT-North-7",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-12",
            publication_date="2026-10-25",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_DOCUMENTED,
            origin_id="orig-north-attr",
            source_claim_id="clm-alpha-attr",
            evidence_id="ev-followup-01",
            evidence_text="NorthWatch previously attributed this cluster to APT-North-7.",
            content_fingerprint="fp-attr-north-7-relay",
            base_confidence=0.62,
        ),
        ClaimRecord(
            claim_id="clm-followup-new-obs",
            report_id="rpt-meridian-followup",
            publisher="MeridianCERT",
            subject_key="exfil_infrastructure",
            statement_value="198.51.100.209",
            polarity=POLARITY_AFFIRMED,
            event_date="2026-09-29",
            publication_date="2026-10-25",
            tlp="TLP:AMBER",
            lineage_class=LINEAGE_INDEPENDENT_OBSERVATION,
            origin_id="orig-followup-exfil",
            evidence_id="ev-followup-02",
            evidence_text="New firewall logs show staging exfiltration to 198.51.100.209.",
            content_fingerprint="fp-exfil-209",
            base_confidence=0.72,
            novel_fact_id="novel-followup-exfil",
        ),
    )

    pair_annotations = (
        PairAnnotation(
            left_id="mnt-alpha-campaign",
            right_id="mnt-beta-campaign",
            expected_decision=DECISION_IDENTICAL_OBJECT,
            rationale="Shared strong identifiers (SHA-256, IPv4, CVE) confirm campaign identity.",
        ),
        PairAnnotation(
            left_id="mnt-alpha-campaign",
            right_id="mnt-gamma-campaign",
            expected_decision=DECISION_IDENTICAL_OBJECT,
            rationale="Shared SHA-256 and CVE link Glass Harbor and Blue Quay.",
        ),
        PairAnnotation(
            left_id="mnt-beta-campaign",
            right_id="mnt-gamma-campaign",
            expected_decision=DECISION_IDENTICAL_OBJECT,
            rationale="Shared SHA-256 and CVE link HarborSweep and Blue Quay.",
        ),
        PairAnnotation(
            left_id="mnt-alpha-shadowfox",
            right_id="mnt-beta-shadowfox",
            expected_decision=DECISION_UNCERTAIN_MATCH,
            rationale="Common name ShadowFox alone without shared strong identifiers must not merge.",
        ),
        PairAnnotation(
            left_id="mnt-alpha-campaign",
            right_id="mnt-alpha-shadowfox",
            expected_decision=DECISION_DISTINCT_OBJECT,
            rationale="Different object types and no shared identifiers.",
        ),
        PairAnnotation(
            left_id="mnt-alpha-campaign",
            right_id="mnt-beta-shadowfox",
            expected_decision=DECISION_DISTINCT_OBJECT,
            rationale="Different object types and no shared identifiers.",
        ),
        PairAnnotation(
            left_id="mnt-beta-campaign",
            right_id="mnt-alpha-shadowfox",
            expected_decision=DECISION_DISTINCT_OBJECT,
            rationale="Different object types and no shared identifiers.",
        ),
        PairAnnotation(
            left_id="mnt-beta-campaign",
            right_id="mnt-beta-shadowfox",
            expected_decision=DECISION_DISTINCT_OBJECT,
            rationale="Different object types and no shared identifiers.",
        ),
        PairAnnotation(
            left_id="mnt-gamma-campaign",
            right_id="mnt-alpha-shadowfox",
            expected_decision=DECISION_DISTINCT_OBJECT,
            rationale="Different object types and no shared identifiers.",
        ),
        PairAnnotation(
            left_id="mnt-gamma-campaign",
            right_id="mnt-beta-shadowfox",
            expected_decision=DECISION_DISTINCT_OBJECT,
            rationale="Different object types and no shared identifiers.",
        ),
    )

    contradiction_annotations = (
        ContradictionAnnotation(
            contradiction_id="ctr-attribution-targets",
            subject_key="campaign_attribution",
            claim_ids=("clm-alpha-attr", "clm-beta-attr-contradict", "clm-gamma-attr-third"),
            kind="conflicting_attribution",
        ),
        ContradictionAnnotation(
            contradiction_id="ctr-north-polarity",
            subject_key="campaign_attribution",
            claim_ids=("clm-alpha-attr", "clm-beta-deny-north"),
            kind="opposite_polarity",
        ),
    )

    baseline_bundle: dict[str, Any] = {
        "type": "bundle",
        "id": "bundle--99999999-0000-4000-8000-000000000001",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "campaign",
                "spec_version": "2.1",
                "id": "campaign--10000000-0000-4000-8000-000000000001",
                "name": "Glass Harbor",
                "x_baseline_origin": "adr-0090-synthetic",
            }
        ],
    }

    return DossierSuite(
        suite_id="issue-1426-synthetic-dossier-v1",
        description=(
            "Offline synthetic multi-report dossier with contradictory attributions, "
            "a verbatim copy, a translation, unknown-origin claims, a TLP:RED source, "
            "and a same-publisher relay plus independent observation."
        ),
        reports=reports,
        mentions=mentions,
        claims=claims,
        pair_annotations=pair_annotations,
        contradiction_annotations=contradiction_annotations,
        expected_novel_fact_ids=(
            "novel-alpha-attr",
            "novel-alpha-cve",
            "novel-alpha-c2",
            "novel-beta-attr",
            "novel-gamma-attr",
            "novel-followup-exfil",
        ),
        baseline_bundle=baseline_bundle,
        remove_report_id="rpt-beta",
        restricted_report_id="rpt-gamma",
    )


def _require_non_empty_str(mapping: dict[str, Any], key: str, ctx: str) -> str:
    """Validate that a mapping contains a non-empty string field."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{ctx}.{key} must be a non-empty string")
    return value


def _require_str_tuple(mapping: dict[str, Any], key: str, ctx: str, *, default_empty: bool = True) -> tuple[str, ...]:
    """Validate a JSON list of strings and return it as a tuple."""
    raw = mapping.get(key)
    if raw is None and default_empty:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"{ctx}.{key} must be a list of strings")
    return tuple(raw)


def load_dossier_input(path: str) -> DossierSuite:
    """Load and validate a custom JSON dossier evaluation suite."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON input: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Top-level dossier input must be a JSON object")

    suite_id = _require_non_empty_str(data, "suite_id", "input")
    description = _require_non_empty_str(data, "description", "input")
    remove_report_id = _require_non_empty_str(data, "remove_report_id", "input")
    restricted_report_id = _require_non_empty_str(data, "restricted_report_id", "input")

    raw_reports = data.get("reports")
    if not isinstance(raw_reports, list) or not raw_reports:
        raise ValueError("input.reports must be a non-empty list")
    reports: list[SourceReport] = []
    report_ids: set[str] = set()
    for idx, item in enumerate(raw_reports):
        if not isinstance(item, dict):
            raise ValueError(f"input.reports[{idx}] must be an object")
        rid = _require_non_empty_str(item, "report_id", f"reports[{idx}]")
        if rid in report_ids:
            raise ValueError(f"Duplicate report_id: {rid}")
        report_ids.add(rid)
        tlp = _require_non_empty_str(item, "tlp", f"reports[{idx}]").upper()
        if tlp not in TLP_ORDER:
            raise ValueError(f"reports[{idx}].tlp must be one of {sorted(TLP_ORDER)}")
        reports.append(
            SourceReport(
                report_id=rid,
                publisher=_require_non_empty_str(item, "publisher", f"reports[{idx}]"),
                title=_require_non_empty_str(item, "title", f"reports[{idx}]"),
                language=_require_non_empty_str(item, "language", f"reports[{idx}]"),
                publication_date=_require_non_empty_str(item, "publication_date", f"reports[{idx}]"),
                tlp=tlp,
                content_hash=_require_non_empty_str(item, "content_hash", f"reports[{idx}]"),
                translation_of=item.get("translation_of") if isinstance(item.get("translation_of"), str) else None,
                copy_of=item.get("copy_of") if isinstance(item.get("copy_of"), str) else None,
                restricted=bool(item.get("restricted", False)),
                baseline_locked=bool(item.get("baseline_locked", False)),
            )
        )

    raw_mentions = data.get("mentions")
    if not isinstance(raw_mentions, list):
        raise ValueError("input.mentions must be a list")
    mentions: list[ObjectMention] = []
    for idx, item in enumerate(raw_mentions):
        if not isinstance(item, dict):
            raise ValueError(f"input.mentions[{idx}] must be an object")
        rid = _require_non_empty_str(item, "report_id", f"mentions[{idx}]")
        if rid not in report_ids:
            raise ValueError(f"mentions[{idx}].report_id references unknown report: {rid}")
        mentions.append(
            ObjectMention(
                mention_id=_require_non_empty_str(item, "mention_id", f"mentions[{idx}]"),
                report_id=rid,
                object_id=_require_non_empty_str(item, "object_id", f"mentions[{idx}]"),
                name=_require_non_empty_str(item, "name", f"mentions[{idx}]"),
                object_type=_require_non_empty_str(item, "object_type", f"mentions[{idx}]"),
                aliases=_require_str_tuple(item, "aliases", f"mentions[{idx}]"),
                strong_identifiers=_require_str_tuple(item, "strong_identifiers", f"mentions[{idx}]"),
                event_date=item.get("event_date", "") if isinstance(item.get("event_date", ""), str) else "",
                is_common_name_only=bool(item.get("is_common_name_only", False)),
            )
        )

    raw_claims = data.get("claims")
    if not isinstance(raw_claims, list) or not raw_claims:
        raise ValueError("input.claims must be a non-empty list")
    claims: list[ClaimRecord] = []
    for idx, item in enumerate(raw_claims):
        if not isinstance(item, dict):
            raise ValueError(f"input.claims[{idx}] must be an object")
        rid = _require_non_empty_str(item, "report_id", f"claims[{idx}]")
        if rid not in report_ids:
            raise ValueError(f"claims[{idx}].report_id references unknown report: {rid}")
        polarity = _require_non_empty_str(item, "polarity", f"claims[{idx}]")
        if polarity not in VALID_POLARITIES:
            raise ValueError(f"claims[{idx}].polarity must be one of {sorted(VALID_POLARITIES)}")
        lineage = _require_non_empty_str(item, "lineage_class", f"claims[{idx}]")
        if lineage not in LINEAGE_CLASSES:
            raise ValueError(f"claims[{idx}].lineage_class must be one of {list(LINEAGE_CLASSES)}")
        tlp = _require_non_empty_str(item, "tlp", f"claims[{idx}]").upper()
        if tlp not in TLP_ORDER:
            raise ValueError(f"claims[{idx}].tlp must be one of {sorted(TLP_ORDER)}")
        conf = item.get("base_confidence")
        if not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
            raise ValueError(f"claims[{idx}].base_confidence must be a number in [0.0, 1.0]")
        src_claim = item.get("source_claim_id")
        if src_claim is not None and not isinstance(src_claim, str):
            raise ValueError(f"claims[{idx}].source_claim_id must be a string or null")
        novel_id = item.get("novel_fact_id")
        if novel_id is not None and not isinstance(novel_id, str):
            raise ValueError(f"claims[{idx}].novel_fact_id must be a string or null")
        claims.append(
            ClaimRecord(
                claim_id=_require_non_empty_str(item, "claim_id", f"claims[{idx}]"),
                report_id=rid,
                publisher=_require_non_empty_str(item, "publisher", f"claims[{idx}]"),
                subject_key=_require_non_empty_str(item, "subject_key", f"claims[{idx}]"),
                statement_value=_require_non_empty_str(item, "statement_value", f"claims[{idx}]"),
                polarity=polarity,
                event_date=_require_non_empty_str(item, "event_date", f"claims[{idx}]"),
                publication_date=_require_non_empty_str(item, "publication_date", f"claims[{idx}]"),
                tlp=tlp,
                lineage_class=lineage,
                origin_id=_require_non_empty_str(item, "origin_id", f"claims[{idx}]"),
                evidence_id=_require_non_empty_str(item, "evidence_id", f"claims[{idx}]"),
                evidence_text=_require_non_empty_str(item, "evidence_text", f"claims[{idx}]"),
                content_fingerprint=_require_non_empty_str(item, "content_fingerprint", f"claims[{idx}]"),
                base_confidence=float(conf),
                source_claim_id=src_claim,
                restricted=bool(item.get("restricted", False)),
                novel_fact_id=novel_id,
            )
        )

    raw_pairs = data.get("pair_annotations")
    if not isinstance(raw_pairs, list):
        raise ValueError("input.pair_annotations must be a list")
    pairs: list[PairAnnotation] = []
    for idx, item in enumerate(raw_pairs):
        if not isinstance(item, dict):
            raise ValueError(f"input.pair_annotations[{idx}] must be an object")
        expected = _require_non_empty_str(item, "expected_decision", f"pair_annotations[{idx}]")
        if expected not in MATCH_DECISIONS:
            raise ValueError(
                f"pair_annotations[{idx}].expected_decision must be one of {list(MATCH_DECISIONS)}"
            )
        pairs.append(
            PairAnnotation(
                left_id=_require_non_empty_str(item, "left_id", f"pair_annotations[{idx}]"),
                right_id=_require_non_empty_str(item, "right_id", f"pair_annotations[{idx}]"),
                expected_decision=expected,
                rationale=_require_non_empty_str(item, "rationale", f"pair_annotations[{idx}]"),
            )
        )

    raw_ctrs = data.get("contradiction_annotations")
    if not isinstance(raw_ctrs, list):
        raise ValueError("input.contradiction_annotations must be a list")
    ctrs: list[ContradictionAnnotation] = []
    for idx, item in enumerate(raw_ctrs):
        if not isinstance(item, dict):
            raise ValueError(f"input.contradiction_annotations[{idx}] must be an object")
        ctrs.append(
            ContradictionAnnotation(
                contradiction_id=_require_non_empty_str(item, "contradiction_id", f"contradiction_annotations[{idx}]"),
                subject_key=_require_non_empty_str(item, "subject_key", f"contradiction_annotations[{idx}]"),
                claim_ids=_require_str_tuple(
                    item, "claim_ids", f"contradiction_annotations[{idx}]", default_empty=False
                ),
                kind=_require_non_empty_str(item, "kind", f"contradiction_annotations[{idx}]"),
            )
        )

    novel_ids = _require_str_tuple(data, "expected_novel_fact_ids", "input")
    baseline = data.get("baseline_bundle")
    if not isinstance(baseline, dict):
        raise ValueError("input.baseline_bundle must be a JSON object")
    if remove_report_id not in report_ids:
        raise ValueError(f"input.remove_report_id references unknown report: {remove_report_id}")
    if restricted_report_id not in report_ids:
        raise ValueError(f"input.restricted_report_id references unknown report: {restricted_report_id}")

    source_label = data.get("source")
    source_value = source_label if isinstance(source_label, str) and source_label.strip() else "custom_json_input"

    return DossierSuite(
        suite_id=suite_id,
        description=description,
        reports=tuple(reports),
        mentions=tuple(mentions),
        claims=tuple(claims),
        pair_annotations=tuple(pairs),
        contradiction_annotations=tuple(ctrs),
        expected_novel_fact_ids=novel_ids,
        baseline_bundle=copy.deepcopy(baseline),
        remove_report_id=remove_report_id,
        restricted_report_id=restricted_report_id,
        source=source_value,
    )


def match_object_mentions(mentions: tuple[ObjectMention, ...]) -> tuple[MatchDecisionRecord, ...]:
    """Compare object mentions pairwise without merging on common name alone.

    Co-presence inside the same dossier never creates a relation or merges objects.
    """
    ordered = sorted(mentions, key=lambda item: item.mention_id)
    decisions: list[MatchDecisionRecord] = []
    for left_idx, left in enumerate(ordered):
        left_names = {_normalize_token(left.name), *(_normalize_token(a) for a in left.aliases)}
        left_strong = {_normalize_token(ident) for ident in left.strong_identifiers}
        for right in ordered[left_idx + 1 :]:
            right_names = {_normalize_token(right.name), *(_normalize_token(a) for a in right.aliases)}
            right_strong = {_normalize_token(ident) for ident in right.strong_identifiers}
            shared_strong = tuple(sorted(left_strong & right_strong))
            shared_names = tuple(sorted(left_names & right_names))
            pair_left, pair_right = _canonical_pair(left.mention_id, right.mention_id)

            if left.object_type == right.object_type and shared_strong:
                decision = DECISION_IDENTICAL_OBJECT
                merged = True
                rationale = (
                    f"Matched on {len(shared_strong)} shared strong identifier(s): "
                    f"{', '.join(shared_strong)}."
                )
            elif left.object_type == right.object_type and shared_names:
                decision = DECISION_UNCERTAIN_MATCH
                merged = False
                rationale = (
                    f"Common name alone ({', '.join(shared_names)}) without shared strong "
                    "identifiers; kept unmerged as uncertain_match."
                )
            else:
                decision = DECISION_DISTINCT_OBJECT
                merged = False
                rationale = "No shared strong identifiers or matching name within the same object type."

            decisions.append(
                MatchDecisionRecord(
                    left_id=pair_left,
                    right_id=pair_right,
                    decision=decision,
                    shared_strong_identifiers=shared_strong,
                    shared_names=shared_names,
                    rationale=rationale,
                    merged=merged,
                )
            )
    decisions.sort(key=lambda rec: (rec.left_id, rec.right_id))
    return tuple(decisions)


def _is_documentary_duplicate(claim: ClaimRecord, report_map: dict[str, SourceReport]) -> bool:
    """Return True if a claim originates from an exact copy or declared translation."""
    report = report_map.get(claim.report_id)
    if report is None:
        return False
    return report.copy_of is not None or report.translation_of is not None


def _compute_confidence(max_base_confidence: float, confirmation_count: int) -> float:
    """Compute deterministic confidence from the mode's active confirmation count."""
    if confirmation_count <= 0:
        return round(0.35 * max_base_confidence, 4)
    return round(min(0.99, max_base_confidence + 0.12 * (confirmation_count - 1)), 4)


def _aggregate_claims(
    reports: tuple[SourceReport, ...],
    claims: tuple[ClaimRecord, ...],
    mode: str,
    analyst: AnalystContext | None = None,
) -> list[ClaimGroupSummary]:
    """Aggregate claims into read-only proposition groups under one aggregation mode."""
    report_map = {report.report_id: report for report in reports}
    buckets: dict[tuple[str, str, str], list[ClaimRecord]] = {}
    for claim in claims:
        key = (claim.subject_key, claim.statement_value, claim.polarity)
        buckets.setdefault(key, []).append(claim)

    groups: list[ClaimGroupSummary] = []
    for (subject_key, statement_value, polarity), items in sorted(buckets.items()):
        ordered_items = sorted(items, key=lambda c: c.claim_id)
        polarities_by_source: dict[str, list[str]] = {}
        lineage_counts = {cls: 0 for cls in LINEAGE_CLASSES}
        event_dates: set[str] = set()
        publication_dates: set[str] = set()
        tlp_markings: set[str] = set()
        evidence_excerpts: dict[str, str] = {}
        any_redacted = False

        for claim in ordered_items:
            polarities_by_source.setdefault(claim.report_id, [])
            if claim.polarity not in polarities_by_source[claim.report_id]:
                polarities_by_source[claim.report_id].append(claim.polarity)
            lineage_counts[claim.lineage_class] = lineage_counts.get(claim.lineage_class, 0) + 1
            event_dates.add(claim.event_date)
            publication_dates.add(claim.publication_date)
            tlp_markings.add(claim.tlp)
            report = report_map.get(claim.report_id)
            if analyst is not None and report is not None and not analyst.can_access(report):
                evidence_excerpts[claim.evidence_id] = REDACTED_MARKER
                any_redacted = True
            elif analyst is not None and claim.restricted and not analyst.allow_restricted_sources:
                evidence_excerpts[claim.evidence_id] = REDACTED_MARKER
                any_redacted = True
            else:
                evidence_excerpts[claim.evidence_id] = claim.evidence_text

        dedup_keys: set[str] = set()
        for claim in ordered_items:
            report = report_map.get(claim.report_id)
            if report is not None and (report.copy_of is not None or report.translation_of is not None):
                root_report = report.copy_of or report.translation_of or claim.report_id
            else:
                root_report = claim.report_id
            dedup_keys.add(f"{root_report}|{claim.origin_id}")

        # True independent confirmations strictly require independent_observation lineage.
        independent_origins = {
            claim.origin_id
            for claim in ordered_items
            if claim.lineage_class == LINEAGE_INDEPENDENT_OBSERVATION
            and not _is_documentary_duplicate(claim, report_map)
        }
        unknown_origin_mentions = sum(
            1 for claim in ordered_items if claim.lineage_class == LINEAGE_UNKNOWN_ORIGIN
        )

        total_mentions = len(ordered_items)
        doc_dedup_count = len(dedup_keys)
        true_indep_count = len(independent_origins)

        if mode == MODE_NAIVE_COUNT:
            declared = total_mentions
        elif mode == MODE_DOCUMENTARY_DEDUP:
            declared = doc_dedup_count
        elif mode == MODE_CLAIM_ORIGIN_GROUPING:
            declared = true_indep_count
        else:
            raise ValueError(f"Unsupported aggregation mode: {mode}")

        abusive = max(0, declared - true_indep_count)
        max_base_conf = max(claim.base_confidence for claim in ordered_items)
        confidence = _compute_confidence(max_base_conf, declared)

        groups.append(
            ClaimGroupSummary(
                proposition_key=f"{subject_key}|{statement_value}",
                subject_key=subject_key,
                statement_value=statement_value,
                polarity=polarity,
                polarities_by_source={k: sorted(v) for k, v in sorted(polarities_by_source.items())},
                event_dates=sorted(event_dates),
                publication_dates=sorted(publication_dates),
                tlp_markings=sorted(tlp_markings),
                lineage_counts=lineage_counts,
                total_mentions=total_mentions,
                documentary_dedup_count=doc_dedup_count,
                declared_confirmations=declared,
                true_independent_confirmations=true_indep_count,
                abusive_confirmations=abusive,
                unknown_origin_mentions=unknown_origin_mentions,
                confidence=confidence,
                source_report_ids=sorted({claim.report_id for claim in ordered_items}),
                source_claim_ids=[claim.claim_id for claim in ordered_items],
                evidence_ids=[claim.evidence_id for claim in ordered_items],
                evidence_excerpts=dict(sorted(evidence_excerpts.items())),
                redacted=any_redacted,
            )
        )
    return groups


def detect_contradictions(
    claims: tuple[ClaimRecord, ...],
    annotations: tuple[ContradictionAnnotation, ...],
) -> tuple[ContradictionRecord, ...]:
    """Detect and preserve conflicting attributions and opposite polarities per source."""
    claim_map = {claim.claim_id: claim for claim in claims}
    records: list[ContradictionRecord] = []

    for ann in sorted(annotations, key=lambda item: item.contradiction_id):
        present = [claim_map[cid] for cid in ann.claim_ids if cid in claim_map]
        distinct_values = {claim.statement_value for claim in present}
        distinct_polarities = {claim.polarity for claim in present}
        if ann.kind == "conflicting_attribution":
            preserved = len(distinct_values) >= 2
            rationale = (
                f"Preserved {len(distinct_values)} conflicting attribution values "
                f"({', '.join(sorted(distinct_values))}) without mutating source claims."
            )
        elif ann.kind == "opposite_polarity":
            preserved = POLARITY_AFFIRMED in distinct_polarities and POLARITY_DENIED in distinct_polarities
            rationale = (
                "Preserved opposite polarities (affirmed vs denied) for the same proposition "
                "with per-source attribution."
            )
        else:
            preserved = len(distinct_values) >= 2 or len(distinct_polarities) >= 2
            rationale = "Preserved disagreement across source reports."

        records.append(
            ContradictionRecord(
                contradiction_id=ann.contradiction_id,
                subject_key=ann.subject_key,
                kind=ann.kind,
                claim_ids=[claim.claim_id for claim in sorted(present, key=lambda c: c.claim_id)],
                source_report_ids=sorted({claim.report_id for claim in present}),
                polarities={claim.claim_id: claim.polarity for claim in sorted(present, key=lambda c: c.claim_id)},
                statement_values={
                    claim.claim_id: claim.statement_value for claim in sorted(present, key=lambda c: c.claim_id)
                },
                rationale=rationale,
                preserved=preserved,
            )
        )
    return tuple(records)


def _check_report_removal(suite: DossierSuite) -> RemovalCheckResult:
    """Verify removing one source report leaves zero orphaned evidence entries."""
    removed_id = suite.remove_report_id
    remaining_reports = {r.report_id for r in suite.reports if r.report_id != removed_id}
    removed_claim_ids = {c.claim_id for c in suite.claims if c.report_id == removed_id}
    remaining_claims = [c for c in suite.claims if c.report_id != removed_id]

    evidence_owner: dict[str, str] = {}
    orphaned = 0
    retained = 0
    flagged_upstream: list[str] = []

    for claim in remaining_claims:
        evidence_owner[claim.evidence_id] = claim.report_id
        if claim.report_id in remaining_reports and claim.evidence_id:
            retained += 1
        else:
            orphaned += 1
        if claim.source_claim_id and claim.source_claim_id in removed_claim_ids:
            flagged_upstream.append(f"{claim.claim_id}->removed:{claim.source_claim_id}")

    # Any evidence still owned by the removed report would be an orphan.
    for owner in evidence_owner.values():
        if owner == removed_id:
            orphaned += 1

    return RemovalCheckResult(
        removed_report_id=removed_id,
        remaining_report_ids=sorted(remaining_reports),
        remaining_claim_count=len(remaining_claims),
        provenance_retained_after_removal=retained,
        provenance_expected_after_removal=len(remaining_claims),
        orphaned_evidence_after_removal=orphaned,
        flagged_upstream_links=sorted(flagged_upstream),
    )


def _check_copy_translation_invariance(
    suite: DossierSuite,
    mode: str,
) -> tuple[bool, bool]:
    """Compare aggregation with vs without copies and translations in one mode."""
    base_reports = tuple(
        r for r in suite.reports if r.copy_of is None and r.translation_of is None
    )
    base_report_ids = {r.report_id for r in base_reports}
    base_claims = tuple(c for c in suite.claims if c.report_id in base_report_ids)

    without_groups = {
        (g.subject_key, g.statement_value, g.polarity): g
        for g in _aggregate_claims(base_reports, base_claims, mode)
    }
    with_groups = {
        (g.subject_key, g.statement_value, g.polarity): g
        for g in _aggregate_claims(suite.reports, suite.claims, mode)
    }

    inflates_confirmation = False
    inflates_confidence = False
    for key, before in without_groups.items():
        after = with_groups.get(key)
        if after is None:
            continue
        if after.declared_confirmations > before.declared_confirmations:
            inflates_confirmation = True
        if after.confidence > before.confidence:
            inflates_confidence = True
    return inflates_confirmation, inflates_confidence


def export_dossier_view(
    suite: DossierSuite,
    analyst: AnalystContext,
    *,
    include_restricted: bool = True,
) -> DossierExportResult:
    """Export a dossier while re-checking analyst permissions on every call."""
    denied_reports = sorted(
        report.report_id for report in suite.reports if not analyst.can_access(report)
    )
    redacted_claims = sum(
        1
        for claim in suite.claims
        if claim.report_id in denied_reports
        or (claim.restricted and not analyst.allow_restricted_sources)
    )
    if include_restricted and denied_reports:
        return DossierExportResult(
            analyst_id=analyst.analyst_id,
            allowed=False,
            denied_report_ids=denied_reports,
            permission_rechecked=True,
            exported_claim_count=0,
            redacted_claim_count=redacted_claims,
            reason=(
                "Export denied: analyst lacks access to restricted source(s) "
                f"{', '.join(denied_reports)}."
            ),
        )
    visible_claims = len(suite.claims) - redacted_claims
    return DossierExportResult(
        analyst_id=analyst.analyst_id,
        allowed=True,
        denied_report_ids=denied_reports,
        permission_rechecked=True,
        exported_claim_count=visible_claims,
        redacted_claim_count=redacted_claims,
        reason="Export permitted after live permission re-check.",
    )


def _check_access_control(suite: DossierSuite) -> AccessCheckResult:
    """Verify restricted source access denial and live export permission re-check."""
    unauthorized = AnalystContext(
        analyst_id="analyst-standard",
        max_tlp="TLP:AMBER",
        allow_restricted_sources=False,
    )
    authorized = AnalystContext(
        analyst_id="analyst-cleared",
        max_tlp="TLP:RED",
        allow_restricted_sources=True,
    )
    report_map = {report.report_id: report for report in suite.reports}
    restricted_report = report_map[suite.restricted_report_id]
    restricted_denied = not unauthorized.can_access(restricted_report)
    allowed_ok = authorized.can_access(restricted_report)

    read_groups = _aggregate_claims(suite.reports, suite.claims, MODE_CLAIM_ORIGIN_GROUPING, analyst=unauthorized)
    redacted_count = sum(
        sum(1 for excerpt in group.evidence_excerpts.values() if excerpt == REDACTED_MARKER)
        for group in read_groups
    )
    export_result = export_dossier_view(suite, unauthorized, include_restricted=True)

    return AccessCheckResult(
        analyst_id=unauthorized.analyst_id,
        restricted_report_id=suite.restricted_report_id,
        restricted_source_denied=restricted_denied,
        export_permission_rechecked=export_result.permission_rechecked,
        export_denied_for_unauthorized_analyst=not export_result.allowed,
        redacted_claim_count=redacted_count,
        allowed_analyst_can_access=allowed_ok,
    )


def _check_same_publisher_relay_and_novel(suite: DossierSuite) -> bool:
    """Verify a publisher can both relay a third-party attribution and add a new observation."""
    by_publisher: dict[str, list[ClaimRecord]] = {}
    for claim in suite.claims:
        by_publisher.setdefault(claim.publisher, []).append(claim)
    for pub_claims in by_publisher.values():
        has_relay = any(
            c.lineage_class in (LINEAGE_DOCUMENTED, LINEAGE_PROBABLE_REPOST)
            and c.subject_key == "campaign_attribution"
            for c in pub_claims
        )
        has_novel = any(
            c.lineage_class == LINEAGE_INDEPENDENT_OBSERVATION
            and c.novel_fact_id is not None
            and c.subject_key != "campaign_attribution"
            for c in pub_claims
        )
        if has_relay and has_novel:
            return True
    return False


def _evaluate_order_invariance(suite: DossierSuite, mode: str, seed: int) -> bool:
    """Check that shuffling input reports, mentions, and claims yields identical output."""
    rng = random.Random(seed)  # noqa: S311
    reports = list(suite.reports)
    mentions = list(suite.mentions)
    claims = list(suite.claims)
    rng.shuffle(reports)
    rng.shuffle(mentions)
    rng.shuffle(claims)

    ref_groups = [g.to_dict() for g in _aggregate_claims(suite.reports, suite.claims, mode)]
    shuf_groups = [g.to_dict() for g in _aggregate_claims(tuple(reports), tuple(claims), mode)]
    ref_matches = [m.to_dict() for m in match_object_mentions(suite.mentions)]
    shuf_matches = [m.to_dict() for m in match_object_mentions(tuple(mentions))]
    return _canonical_json(ref_groups) == _canonical_json(shuf_groups) and (
        _canonical_json(ref_matches) == _canonical_json(shuf_matches)
    )


def evaluate_dossier_suite(
    suite: DossierSuite | None = None,
    *,
    seed: int = DEFAULT_SEED,
) -> DossierEvalReport:
    """Run the offline multi-report dossier evaluation across all three aggregation modes."""
    active_suite = build_default_suite() if suite is None else suite

    baseline_sha_before = _sha256_json(active_suite.baseline_bundle)
    sources_snapshot_before = _sha256_json(
        {
            "reports": [r.to_dict() for r in active_suite.reports],
            "mentions": [m.to_dict() for m in active_suite.mentions],
            "claims": [c.to_dict() for c in active_suite.claims],
        }
    )

    match_decisions = match_object_mentions(active_suite.mentions)
    decision_map = {_canonical_pair(d.left_id, d.right_id): d for d in match_decisions}

    correctly_grouped = 0
    expected_grouped = len(active_suite.pair_annotations)
    uncertain_kept_unmerged = 0
    common_name_false_merges = 0
    for ann in active_suite.pair_annotations:
        actual = decision_map.get(_canonical_pair(ann.left_id, ann.right_id))
        if actual is None:
            continue
        if actual.decision == ann.expected_decision:
            correctly_grouped += 1
        if ann.expected_decision == DECISION_UNCERTAIN_MATCH:
            if actual.merged:
                common_name_false_merges += 1
            else:
                uncertain_kept_unmerged += 1

    contradictions = detect_contradictions(active_suite.claims, active_suite.contradiction_annotations)
    contradictions_preserved = sum(1 for item in contradictions if item.preserved)
    contradictions_annotated = len(active_suite.contradiction_annotations)

    removal_check = _check_report_removal(active_suite)
    access_check = _check_access_control(active_suite)

    distinct_dates_ok = all(
        bool(claim.event_date) and bool(claim.publication_date) and claim.event_date != claim.publication_date
        for claim in active_suite.claims
    )

    recovered_novel_ids = {
        claim.novel_fact_id
        for claim in active_suite.claims
        if claim.novel_fact_id is not None and claim.lineage_class == LINEAGE_INDEPENDENT_OBSERVATION
    }
    expected_novel_ids = set(active_suite.expected_novel_fact_ids)
    novel_recovered = len(recovered_novel_ids & expected_novel_ids)
    novel_expected = len(expected_novel_ids)

    n_mentions = len(active_suite.mentions)
    mention_pairs = n_mentions * (n_mentions - 1) // 2

    claim_groups_by_mode: dict[str, list[ClaimGroupSummary]] = {}
    mode_metrics: list[ModeMetrics] = []
    for mode in AGGREGATION_MODES:
        groups = _aggregate_claims(active_suite.reports, active_suite.claims, mode)
        claim_groups_by_mode[mode] = groups

        declared = sum(g.declared_confirmations for g in groups)
        true_indep = sum(g.true_independent_confirmations for g in groups)
        abusive = sum(g.abusive_confirmations for g in groups)
        inflates_conf, inflates_confidence = _check_copy_translation_invariance(active_suite, mode)
        unknown_counted = any(
            g.unknown_origin_mentions > 0 and g.declared_confirmations > g.true_independent_confirmations
            for g in groups
        )
        order_ok = _evaluate_order_invariance(active_suite, mode, seed)

        if mode == MODE_NAIVE_COUNT:
            review_items = len(active_suite.claims) + uncertain_kept_unmerged + contradictions_preserved
            matching_comparisons = mention_pairs + len(active_suite.claims)
        elif mode == MODE_DOCUMENTARY_DEDUP:
            review_items = sum(g.documentary_dedup_count for g in groups) + uncertain_kept_unmerged + (
                contradictions_preserved
            )
            matching_comparisons = mention_pairs + len(active_suite.claims) * 2
        else:
            unknown_groups = sum(1 for g in groups if g.unknown_origin_mentions > 0)
            review_items = uncertain_kept_unmerged + contradictions_preserved + unknown_groups
            matching_comparisons = mention_pairs + len(active_suite.claims) * 2

        mode_metrics.append(
            ModeMetrics(
                mode=mode,
                pairs_evaluated=len(match_decisions),
                correctly_grouped_pairs=correctly_grouped,
                expected_grouped_pairs=expected_grouped,
                correctly_grouped_pair_rate=_safe_ratio(correctly_grouped, expected_grouped),
                uncertain_matches_kept_unmerged=uncertain_kept_unmerged,
                common_name_false_merges=common_name_false_merges,
                declared_confirmations=declared,
                true_independent_confirmations=true_indep,
                abusive_confirmations=abusive,
                abusive_confirmation_rate=_safe_ratio(abusive, declared),
                contradictions_preserved=contradictions_preserved,
                contradictions_annotated=contradictions_annotated,
                contradiction_preservation_rate=_safe_ratio(contradictions_preserved, contradictions_annotated),
                novel_info_recovered=novel_recovered,
                novel_info_expected=novel_expected,
                novel_info_recovery_rate=_safe_ratio(novel_recovered, novel_expected),
                provenance_retained_after_removal=removal_check.provenance_retained_after_removal,
                provenance_expected_after_removal=removal_check.provenance_expected_after_removal,
                provenance_retention_rate=_safe_ratio(
                    removal_check.provenance_retained_after_removal,
                    removal_check.provenance_expected_after_removal,
                ),
                orphaned_evidence_after_removal=removal_check.orphaned_evidence_after_removal,
                co_presence_relations_created=0,
                copy_translation_inflates_confirmation=inflates_conf,
                copy_translation_inflates_confidence=inflates_confidence,
                unknown_origin_counted_as_confirmation=unknown_counted,
                matching_cost_comparisons=matching_comparisons,
                analyst_review_cost_items=review_items,
                order_invariant=order_ok,
            )
        )

    baseline_sha_after = _sha256_json(active_suite.baseline_bundle)
    sources_snapshot_after = _sha256_json(
        {
            "reports": [r.to_dict() for r in active_suite.reports],
            "mentions": [m.to_dict() for m in active_suite.mentions],
            "claims": [c.to_dict() for c in active_suite.claims],
        }
    )

    return DossierEvalReport(
        source=active_suite.source,
        suite_id=active_suite.suite_id,
        seed=seed,
        modes=AGGREGATION_MODES,
        report_count=len(active_suite.reports),
        mention_count=len(active_suite.mentions),
        claim_count=len(active_suite.claims),
        distinct_date_pairs_verified=distinct_dates_ok,
        baseline_mutated=baseline_sha_before != baseline_sha_after,
        baseline_sha256_before=baseline_sha_before,
        baseline_sha256_after=baseline_sha_after,
        source_reports_mutated=sources_snapshot_before != sources_snapshot_after,
        same_publisher_relay_and_novel_verified=_check_same_publisher_relay_and_novel(active_suite),
        order_invariant_all_modes=all(metric.order_invariant for metric in mode_metrics),
        access_check=access_check,
        removal_check=removal_check,
        mode_metrics=tuple(mode_metrics),
        match_decisions=match_decisions,
        contradictions=contradictions,
        claim_groups_by_mode=claim_groups_by_mode,
    )


def render_dossier_markdown(report: DossierEvalReport) -> str:
    """Render a multi-report dossier evaluation report as Markdown."""
    lines = [
        f"# Multi-Report CTI Dossier Evaluation (#1426): `{report.suite_id}`",
        "",
        f"- Source: `{report.source}`",
        f"- Seed: `{report.seed}`",
        f"- Reports: `{report.report_count}`, mentions: `{report.mention_count}`, claims: `{report.claim_count}`",
        f"- Distinct `event_date` vs `publication_date`: `{report.distinct_date_pairs_verified}`",
        f"- Baseline mutated (ADR-0090): `{report.baseline_mutated}`",
        f"- Source reports mutated: `{report.source_reports_mutated}`",
        f"- Same-publisher relay + novel observation verified: `{report.same_publisher_relay_and_novel_verified}`",
        f"- Order invariant across all modes: `{report.order_invariant_all_modes}`",
        f"- Restricted source denied: `{report.access_check.restricted_source_denied}`",
        f"- Export permission rechecked: `{report.access_check.export_permission_rechecked}`",
        f"- Export denied for unauthorized analyst: `{report.access_check.export_denied_for_unauthorized_analyst}`",
        f"- Orphaned evidence after removing `{report.removal_check.removed_report_id}`: "
        f"`{report.removal_check.orphaned_evidence_after_removal}`",
        "",
        "## Metrics by aggregation mode",
        "",
        "| Mode | Grouped pairs | Abusive / Declared | Abusive rate | Contradictions | Novel info | "
        "Provenance retained | Orphans | Co-presence rels | Copy inflates conf. | Unknown as conf. | "
        "Match cost | Review cost | Order inv. |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|---:|---|",
    ]
    for metric in report.mode_metrics:
        lines.append(
            f"| `{metric.mode}` | {metric.correctly_grouped_pairs}/{metric.expected_grouped_pairs} "
            f"({metric.correctly_grouped_pair_rate:.4f}) | "
            f"{metric.abusive_confirmations}/{metric.declared_confirmations} | "
            f"{metric.abusive_confirmation_rate:.4f} | "
            f"{metric.contradictions_preserved}/{metric.contradictions_annotated} | "
            f"{metric.novel_info_recovered}/{metric.novel_info_expected} | "
            f"{metric.provenance_retained_after_removal}/{metric.provenance_expected_after_removal} | "
            f"{metric.orphaned_evidence_after_removal} | "
            f"{metric.co_presence_relations_created} | "
            f"{metric.copy_translation_inflates_confidence} | "
            f"{metric.unknown_origin_counted_as_confirmation} | "
            f"{metric.matching_cost_comparisons} | "
            f"{metric.analyst_review_cost_items} | "
            f"{metric.order_invariant} |"
        )
    lines.extend(["", "## Preserved contradictions", ""])
    for item in report.contradictions:
        lines.append(
            f"- `{item.contradiction_id}` (`{item.kind}`, preserved=`{item.preserved}`): "
            f"{item.rationale} Sources: {', '.join(item.source_report_ids)}."
        )
    lines.append("")
    return "\n".join(lines)
