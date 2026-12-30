# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness for external KB entity linking (#950).

Pure-stdlib, deterministic evaluator that models extending MITRE ATT&CK alias
canonicalisation (``pipeline/aliases.py``) with offline, pinned, and
checksum-verified external knowledge bases (Malpedia and MISP galaxies).

Design invariants:

* **Offline and air-gap ready.**  Zero network calls and zero live LLM calls
  (``live_network_executed=False``, ``real_llm_executed=False``).  External KB
  entries are accepted only when ``offline_pinned=True``, ``license_id`` is
  non-empty, ``sha256_digest`` is a valid 64-hex digest, ``sha256_verified``
  is ``True``, and the reference URL uses ``https`` with an exact allowlisted
  hostname via ``urllib.parse.urlsplit``.
* **Fail-closed manifest validation.**  Missing licenses, unverified or
  malformed checksums, unknown sources, non-offline manifests, or disallowed
  reference hosts are rejected before indexing.
* **No silent cross-family rename or wrong merge.**  Conflicting entity
  families (``actor`` vs ``software``) across KBs or for a typed mention route
  to ``review_type_conflict``.  Aliases shared by two or more distinct
  canonical entities in the same family route to ``review_ambiguous``.
* **Preservation of external references.**  Duplicate canonical entries
  sharing the same normalized canonical name and entity family across KBs merge
  into one cluster using ATT&CK-first canonical precedence while preserving all
  ``external_references`` deterministically.
* **Order invariance.**  Every scenario is also evaluated on a deterministically
  shuffled entry order (``random.Random(seed)``) to verify identical outcomes.
* **No custom top-level exception classes.**  Validation failures raise stdlib
  ``ValueError``.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "ctiparsor-external-kb-linking-eval/1"
EVALUATOR_VERSION = "external_kb_linking_eval/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-external-kb-linking-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_input"

MODE_ATTACK_BASELINE = "attack_only_baseline"
MODE_ATTACK_PLUS_EXTERNAL = "attack_plus_external_kbs"

MAX_INPUT_BYTES = 20 * 1024 * 1024

# Supported knowledge-base sources in deterministic canonical precedence order.
SOURCE_ATTACK = "mitre_attack"
SOURCE_MALPEDIA = "malpedia"
SOURCE_MISP_GALAXY = "misp_galaxy"
KNOWN_SOURCES: tuple[str, ...] = (
    SOURCE_ATTACK,
    SOURCE_MALPEDIA,
    SOURCE_MISP_GALAXY,
)
SOURCE_PRIORITY: dict[str, int] = {
    SOURCE_ATTACK: 0,
    SOURCE_MALPEDIA: 1,
    SOURCE_MISP_GALAXY: 2,
}

# Exact allowlisted hostnames per source (checked via urlsplit().hostname).
ALLOWED_SOURCE_HOSTS: dict[str, frozenset[str]] = {
    SOURCE_ATTACK: frozenset({"attack.example.org", "attack.mitre.org"}),
    SOURCE_MALPEDIA: frozenset(
        {"malpedia.example.org", "malpedia.caad.fkie.fraunhofer.de"}
    ),
    SOURCE_MISP_GALAXY: frozenset({"misp.example.org", "www.misp-project.org"}),
}

# Canonical entity types and family mapping mirroring pipeline/aliases.py.
ENTITY_THREAT_ACTOR = "threat-actor"
ENTITY_INTRUSION_SET = "intrusion-set"
ENTITY_MALWARE = "malware"
ENTITY_TOOL = "tool"

_ENTITY_TYPE_NORMALIZATION: dict[str, str] = {
    "threat-actor": ENTITY_THREAT_ACTOR,
    "threat_actor": ENTITY_THREAT_ACTOR,
    "intrusion-set": ENTITY_INTRUSION_SET,
    "intrusion_set": ENTITY_INTRUSION_SET,
    "malware": ENTITY_MALWARE,
    "tool": ENTITY_TOOL,
}
ENTITY_FAMILY: dict[str, str] = {
    ENTITY_THREAT_ACTOR: "actor",
    ENTITY_INTRUSION_SET: "actor",
    ENTITY_MALWARE: "software",
    ENTITY_TOOL: "software",
}

# Linking outcomes.
OUTCOME_LINKED = "linked"
OUTCOME_UNMATCHED = "unmatched"
OUTCOME_REVIEW_TYPE_CONFLICT = "review_type_conflict"
OUTCOME_REVIEW_AMBIGUOUS = "review_ambiguous"
VALID_OUTCOMES: frozenset[str] = frozenset(
    {
        OUTCOME_LINKED,
        OUTCOME_UNMATCHED,
        OUTCOME_REVIEW_TYPE_CONFLICT,
        OUTCOME_REVIEW_AMBIGUOUS,
    }
)
REVIEW_OUTCOMES: frozenset[str] = frozenset(
    {OUTCOME_REVIEW_TYPE_CONFLICT, OUTCOME_REVIEW_AMBIGUOUS}
)

# Manifest readiness statuses.
MANIFEST_ACCEPTED = "accepted"
MANIFEST_REJECTED_UNKNOWN_SOURCE = "rejected_unknown_source"
MANIFEST_REJECTED_MISSING_VERSION = "rejected_missing_version"
MANIFEST_REJECTED_MISSING_LICENSE = "rejected_missing_license"
MANIFEST_REJECTED_INVALID_CHECKSUM = "rejected_invalid_checksum"
MANIFEST_REJECTED_UNVERIFIED_CHECKSUM = "rejected_unverified_checksum"
MANIFEST_REJECTED_NETWORK_SOURCE = "rejected_network_source"
MANIFEST_REJECTED_INVALID_URL = "rejected_invalid_url"
MANIFEST_REJECTED_INVALID_ENTITY_TYPE = "rejected_invalid_entity_type"

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Synthetic RFC 2606 digests (repeating dummy hex strings, never real secrets).
_DIGEST_ATTACK = "a" * 64
_DIGEST_MALPEDIA = "b" * 64
_DIGEST_MISP = "c" * 64
_DIGEST_BAD_LICENSE = "d" * 64
_DIGEST_UNVERIFIED = "e" * 64


def normalize_surface(text: str) -> str:
    """Normalize an entity name or alias for case-insensitive lookup."""
    return " ".join(text.strip().lower().split())


def normalize_entity_type(entity_type: str) -> str:
    """Normalize a STIX or gazetteer entity type label, or raise ``ValueError``."""
    raw = entity_type.strip().lower()
    normalized = _ENTITY_TYPE_NORMALIZATION.get(raw)
    if normalized is None:
        raise ValueError(f"unsupported entity_type: {entity_type!r}")
    return normalized


def compute_sha256_hex(payload: bytes) -> str:
    """Return the lowercase SHA-256 hex digest for *payload* bytes."""
    return hashlib.sha256(payload).hexdigest()


def _validate_reference_url(source: str, url: str) -> tuple[bool, str]:
    """Validate *url* uses HTTPS and an exact allowlisted host for *source*."""
    if not url or not isinstance(url, str):
        return False, "empty_url"
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        return False, "url_scheme_must_be_https"
    if parsed.username or parsed.password:
        return False, "url_userinfo_forbidden"
    hostname = (parsed.hostname or "").lower()
    allowed = ALLOWED_SOURCE_HOSTS.get(source, frozenset())
    if not hostname or hostname not in allowed:
        return False, f"url_host_not_allowed:{hostname or 'empty'}"
    return True, "ok"


def _round4(value: float) -> float:
    """Round a floating-point metric deterministically to four decimal places."""
    return round(float(value), 4)


def _safe_ratio(numerator: int, denominator: int) -> float:
    """Return ``numerator / denominator`` or ``0.0`` when *denominator* is zero."""
    if denominator <= 0:
        return 0.0
    return _round4(numerator / denominator)


def summarize_gazetteer_json(path: str | Path) -> dict[str, Any]:
    """Compute read-only baseline summary statistics for a gazetteer JSON file."""
    target = Path(path)
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"gazetteer root must be a JSON list, got {type(raw).__name__}")
    by_type: dict[str, int] = defaultdict(int)
    by_domain: dict[str, int] = defaultdict(int)
    name2ids: dict[str, set[str]] = defaultdict(set)
    id2type: dict[str, str] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        mid = str(entry.get("mitre_id") or "").strip()
        if not mid:
            continue
        etype = str(entry.get("entity_type") or "").strip().lower()
        domain = str(entry.get("domain") or "").strip().lower()
        if etype:
            by_type[etype] += 1
            id2type[mid] = etype
        if domain:
            by_domain[domain] += 1
        for key in ("name", "canonical"):
            val = str(entry.get(key) or "")
            norm = normalize_surface(val)
            if norm:
                name2ids[norm].add(mid)
    ambiguous = {k: v for k, v in name2ids.items() if len(v) > 1}
    cross_family = 0
    for ids in ambiguous.values():
        families = {
            ENTITY_FAMILY.get(_ENTITY_TYPE_NORMALIZATION.get(id2type.get(i, ""), ""))
            for i in ids
        }
        families.discard(None)
        if len(families) > 1:
            cross_family += 1
    return {
        "entry_count": len(raw),
        "unique_entity_ids": len(id2type),
        "unique_surface_forms": len(name2ids),
        "ambiguous_surface_forms": len(ambiguous),
        "cross_family_ambiguous_forms": cross_family,
        "entries_by_type": dict(sorted(by_type.items())),
        "entries_by_domain": dict(sorted(by_domain.items())),
    }


@dataclass(frozen=True)
class ExternalReference:
    """STIX-style external reference preserved for a linked entity."""

    source_name: str
    external_id: str
    url: str
    source_version: str
    license_id: str

    def to_dict(self) -> dict[str, str]:
        """Serialize this external reference to a JSON-ready dictionary."""
        return {
            "source_name": self.source_name,
            "external_id": self.external_id,
            "url": self.url,
            "source_version": self.source_version,
            "license_id": self.license_id,
        }


@dataclass(frozen=True)
class KBEntry:
    """One offline, source-tagged knowledge-base record candidate."""

    entry_id: str
    source: str
    source_version: str
    license_id: str
    sha256_digest: str
    sha256_verified: bool
    canonical_name: str
    entity_type: str
    external_id: str
    external_url: str
    aliases: tuple[str, ...] = ()
    offline_pinned: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize this KB entry to a JSON-ready dictionary."""
        return {
            "entry_id": self.entry_id,
            "source": self.source,
            "source_version": self.source_version,
            "license_id": self.license_id,
            "sha256_digest": self.sha256_digest,
            "sha256_verified": self.sha256_verified,
            "canonical_name": self.canonical_name,
            "entity_type": self.entity_type,
            "external_id": self.external_id,
            "external_url": self.external_url,
            "aliases": list(self.aliases),
            "offline_pinned": self.offline_pinned,
        }


@dataclass(frozen=True)
class ManifestCheckResult:
    """Outcome of fail-closed license, checksum, and air-gap validation."""

    entry_id: str
    source: str
    accepted: bool
    status: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this manifest check result to a JSON-ready dictionary."""
        return {
            "entry_id": self.entry_id,
            "source": self.source,
            "accepted": self.accepted,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class MentionQuery:
    """Entity mention submitted to the linking harness."""

    mention_id: str
    surface_form: str
    entity_type: str

    def to_dict(self) -> dict[str, str]:
        """Serialize this mention query to a JSON-ready dictionary."""
        return {
            "mention_id": self.mention_id,
            "surface_form": self.surface_form,
            "entity_type": self.entity_type,
        }


@dataclass(frozen=True)
class ExpectedOutcome:
    """Gold expectation for a linking scenario."""

    outcome: str
    expected_external_ids: tuple[str, ...] = ()
    expected_canonical_name: str | None = None
    expected_conflict_ids: tuple[str, ...] = ()
    expected_sources: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this expected outcome to a JSON-ready dictionary."""
        return {
            "outcome": self.outcome,
            "expected_external_ids": list(self.expected_external_ids),
            "expected_canonical_name": self.expected_canonical_name,
            "expected_conflict_ids": list(self.expected_conflict_ids),
            "expected_sources": list(self.expected_sources),
        }


@dataclass(frozen=True)
class LinkingScenario:
    """One self-contained offline evaluation scenario."""

    scenario_id: str
    title: str
    category: str
    description: str
    entries: tuple[KBEntry, ...]
    mention: MentionQuery
    expected: ExpectedOutcome
    expected_manifest_rejections: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario definition to a JSON-ready dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "category": self.category,
            "description": self.description,
            "entries": [entry.to_dict() for entry in self.entries],
            "mention": self.mention.to_dict(),
            "expected": self.expected.to_dict(),
            "expected_manifest_rejections": dict(self.expected_manifest_rejections),
        }


@dataclass(frozen=True)
class LinkDecision:
    """Decision returned by either the baseline or extended linking index."""

    mode: str
    mention_id: str
    outcome: str
    canonical_name: str | None
    external_ids: tuple[str, ...]
    external_references: tuple[ExternalReference, ...]
    conflict_candidates: tuple[str, ...]
    sources_used: tuple[str, ...]
    routed_to_review: bool
    silent_wrong_merge: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this linking decision to a JSON-ready dictionary."""
        return {
            "mode": self.mode,
            "mention_id": self.mention_id,
            "outcome": self.outcome,
            "canonical_name": self.canonical_name,
            "external_ids": list(self.external_ids),
            "external_references": [ref.to_dict() for ref in self.external_references],
            "conflict_candidates": list(self.conflict_candidates),
            "sources_used": list(self.sources_used),
            "routed_to_review": self.routed_to_review,
            "silent_wrong_merge": self.silent_wrong_merge,
        }


@dataclass(frozen=True)
class ScenarioResult:
    """Per-scenario comparison between baseline and extended linkers."""

    scenario_id: str
    category: str
    baseline: LinkDecision
    extended: LinkDecision
    manifest_checks: tuple[ManifestCheckResult, ...]
    baseline_link_correct: bool
    extended_link_correct: bool
    conflict_routing_correct: bool
    manifest_rejection_correct: bool
    external_refs_preserved: bool
    order_invariant: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario evaluation result to a JSON-ready dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "baseline": self.baseline.to_dict(),
            "extended": self.extended.to_dict(),
            "manifest_checks": [chk.to_dict() for chk in self.manifest_checks],
            "baseline_link_correct": self.baseline_link_correct,
            "extended_link_correct": self.extended_link_correct,
            "conflict_routing_correct": self.conflict_routing_correct,
            "manifest_rejection_correct": self.manifest_rejection_correct,
            "external_refs_preserved": self.external_refs_preserved,
            "order_invariant": self.order_invariant,
        }


@dataclass(frozen=True)
class ModeMetrics:
    """Aggregate linking metrics for one evaluation mode."""

    mode: str
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    silent_wrong_merge_count: int
    review_routing_count: int
    linked_count: int
    unmatched_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize these mode metrics to a JSON-ready dictionary."""
        return {
            "mode": self.mode,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "silent_wrong_merge_count": self.silent_wrong_merge_count,
            "review_routing_count": self.review_routing_count,
            "linked_count": self.linked_count,
            "unmatched_count": self.unmatched_count,
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Full structured report emitted by the #950 offline evaluation harness."""

    schema_version: str
    evaluator_version: str
    dataset_version: str
    source: str
    seed: int
    real_llm_executed: bool
    live_network_executed: bool
    scenario_count: int
    baseline_metrics: ModeMetrics
    extended_metrics: ModeMetrics
    recall_gain: float
    f1_gain: float
    silent_wrong_merge_count: int
    conflict_review_routing_accuracy: float
    conflict_review_correct: int
    conflict_review_total: int
    manifest_rejection_accuracy: float
    manifest_rejection_correct: int
    manifest_rejection_total: int
    external_references_preservation_rate: float
    external_references_preserved_count: int
    external_references_total: int
    order_invariance_rate: float
    order_invariant_count: int
    all_invariants_met: bool
    scenarios: tuple[ScenarioResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluation report to a JSON-ready dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "dataset_version": self.dataset_version,
            "source": self.source,
            "seed": self.seed,
            "real_llm_executed": self.real_llm_executed,
            "live_network_executed": self.live_network_executed,
            "scenario_count": self.scenario_count,
            "baseline_metrics": self.baseline_metrics.to_dict(),
            "extended_metrics": self.extended_metrics.to_dict(),
            "recall_gain": self.recall_gain,
            "f1_gain": self.f1_gain,
            "silent_wrong_merge_count": self.silent_wrong_merge_count,
            "conflict_review_routing_accuracy": self.conflict_review_routing_accuracy,
            "conflict_review_correct": self.conflict_review_correct,
            "conflict_review_total": self.conflict_review_total,
            "manifest_rejection_accuracy": self.manifest_rejection_accuracy,
            "manifest_rejection_correct": self.manifest_rejection_correct,
            "manifest_rejection_total": self.manifest_rejection_total,
            "external_references_preservation_rate": (
                self.external_references_preservation_rate
            ),
            "external_references_preserved_count": (
                self.external_references_preserved_count
            ),
            "external_references_total": self.external_references_total,
            "order_invariance_rate": self.order_invariance_rate,
            "order_invariant_count": self.order_invariant_count,
            "all_invariants_met": self.all_invariants_met,
            "scenarios": [sc.to_dict() for sc in self.scenarios],
        }


def validate_kb_entry_manifest(entry: KBEntry) -> ManifestCheckResult:
    """Validate license, checksum, source, URL, and air-gap readiness (fail-closed)."""
    if entry.source not in KNOWN_SOURCES:
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_UNKNOWN_SOURCE,
            reason=f"unknown KB source: {entry.source!r}",
        )
    if not entry.offline_pinned:
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_NETWORK_SOURCE,
            reason="entry is not pinned for offline air-gapped execution",
        )
    if not entry.source_version.strip():
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_MISSING_VERSION,
            reason="source_version is required for reproducible pinning",
        )
    if not entry.license_id.strip():
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_MISSING_LICENSE,
            reason="license_id is required before indexing external KB data",
        )
    if not _SHA256_RE.match(entry.sha256_digest.strip()):
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_INVALID_CHECKSUM,
            reason="sha256_digest must be a 64-character hexadecimal string",
        )
    if not entry.sha256_verified:
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_UNVERIFIED_CHECKSUM,
            reason="sha256_verified must be True before indexing",
        )
    url_ok, url_reason = _validate_reference_url(entry.source, entry.external_url)
    if not url_ok:
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_INVALID_URL,
            reason=url_reason,
        )
    try:
        normalize_entity_type(entry.entity_type)
    except ValueError as exc:
        return ManifestCheckResult(
            entry_id=entry.entry_id,
            source=entry.source,
            accepted=False,
            status=MANIFEST_REJECTED_INVALID_ENTITY_TYPE,
            reason=str(exc),
        )
    return ManifestCheckResult(
        entry_id=entry.entry_id,
        source=entry.source,
        accepted=True,
        status=MANIFEST_ACCEPTED,
        reason="offline manifest validated",
    )


@dataclass(frozen=True)
class _EntityCluster:
    """Merged canonical entity identity within a single entity family."""

    family: str
    canonical_key: str
    canonical_name: str
    sources: tuple[str, ...]
    external_ids: tuple[str, ...]
    external_references: tuple[ExternalReference, ...]


class SourceTaggedAliasIndex:
    """Offline source-tagged alias index enforcing family and ambiguity safety."""

    def __init__(
        self,
        entries: Sequence[KBEntry],
        *,
        allowed_sources: frozenset[str],
        mode: str,
    ) -> None:
        """Build an alias index from validated *entries* restricted to *allowed_sources*."""
        self.mode = mode
        self.allowed_sources = allowed_sources
        checks: list[ManifestCheckResult] = []
        accepted_entries: list[KBEntry] = []
        for entry in entries:
            if entry.source not in allowed_sources:
                continue
            chk = validate_kb_entry_manifest(entry)
            checks.append(chk)
            if chk.accepted:
                accepted_entries.append(entry)
        self.manifest_checks: tuple[ManifestCheckResult, ...] = tuple(checks)
        self._clusters, self._surface_to_clusters = self._build_clusters(accepted_entries)

    @staticmethod
    def _build_clusters(
        entries: Sequence[KBEntry],
    ) -> tuple[dict[tuple[str, str], _EntityCluster], dict[str, tuple[tuple[str, str], ...]]]:
        """Group accepted entries sharing ``(family, canonical_key)`` deterministically."""
        grouped: dict[tuple[str, str], list[KBEntry]] = defaultdict(list)
        for entry in entries:
            norm_type = normalize_entity_type(entry.entity_type)
            family = ENTITY_FAMILY[norm_type]
            canon_key = normalize_surface(entry.canonical_name)
            grouped[(family, canon_key)].append(entry)

        clusters: dict[tuple[str, str], _EntityCluster] = {}
        surface_map: dict[str, set[tuple[str, str]]] = defaultdict(set)
        for cluster_key in sorted(grouped):
            family, canon_key = cluster_key
            members = sorted(
                grouped[cluster_key],
                key=lambda item: (
                    SOURCE_PRIORITY.get(item.source, 99),
                    item.external_id,
                    item.entry_id,
                ),
            )
            chosen_name = members[0].canonical_name.strip()
            refs_by_key: dict[tuple[str, str], ExternalReference] = {}
            for member in members:
                ref = ExternalReference(
                    source_name=member.source,
                    external_id=member.external_id.strip(),
                    url=member.external_url.strip(),
                    source_version=member.source_version.strip(),
                    license_id=member.license_id.strip(),
                )
                refs_by_key[(ref.source_name, ref.external_id)] = ref
                surface_map[canon_key].add(cluster_key)
                for alias in member.aliases:
                    norm_alias = normalize_surface(alias)
                    if norm_alias:
                        surface_map[norm_alias].add(cluster_key)

            ordered_refs = tuple(
                refs_by_key[k] for k in sorted(refs_by_key)
            )
            external_ids = tuple(sorted({ref.external_id for ref in ordered_refs}))
            sources = tuple(sorted({ref.source_name for ref in ordered_refs}))
            clusters[cluster_key] = _EntityCluster(
                family=family,
                canonical_key=canon_key,
                canonical_name=chosen_name,
                sources=sources,
                external_ids=external_ids,
                external_references=ordered_refs,
            )

        frozen_surface = {
            surface: tuple(sorted(keys)) for surface, keys in surface_map.items()
        }
        return clusters, frozen_surface

    def resolve(self, mention: MentionQuery) -> LinkDecision:
        """Resolve *mention* deterministically with conflict and ambiguity routing."""
        norm_type = normalize_entity_type(mention.entity_type)
        wanted_family = ENTITY_FAMILY[norm_type]
        surface_key = normalize_surface(mention.surface_form)
        cluster_keys = self._surface_to_clusters.get(surface_key, ())
        if not cluster_keys:
            return LinkDecision(
                mode=self.mode,
                mention_id=mention.mention_id,
                outcome=OUTCOME_UNMATCHED,
                canonical_name=None,
                external_ids=(),
                external_references=(),
                conflict_candidates=(),
                sources_used=(),
                routed_to_review=False,
                silent_wrong_merge=False,
            )

        matched_clusters = [self._clusters[k] for k in cluster_keys]
        families_present = {cluster.family for cluster in matched_clusters}

        # Cross-family conflict: either multiple families share this surface form
        # across KBs, or the only known family disagrees with the queried type.
        if len(families_present) > 1 or wanted_family not in families_present:
            conflict_ids = tuple(
                sorted(
                    {
                        ext_id
                        for cluster in matched_clusters
                        for ext_id in cluster.external_ids
                    }
                )
            )
            sources_used = tuple(
                sorted(
                    {
                        src
                        for cluster in matched_clusters
                        for src in cluster.sources
                    }
                )
            )
            return LinkDecision(
                mode=self.mode,
                mention_id=mention.mention_id,
                outcome=OUTCOME_REVIEW_TYPE_CONFLICT,
                canonical_name=None,
                external_ids=(),
                external_references=(),
                conflict_candidates=conflict_ids,
                sources_used=sources_used,
                routed_to_review=True,
                silent_wrong_merge=False,
            )

        same_family = [c for c in matched_clusters if c.family == wanted_family]
        if len(same_family) > 1:
            conflict_ids = tuple(
                sorted(
                    {
                        ext_id
                        for cluster in same_family
                        for ext_id in cluster.external_ids
                    }
                )
            )
            sources_used = tuple(
                sorted(
                    {
                        src
                        for cluster in same_family
                        for src in cluster.sources
                    }
                )
            )
            return LinkDecision(
                mode=self.mode,
                mention_id=mention.mention_id,
                outcome=OUTCOME_REVIEW_AMBIGUOUS,
                canonical_name=None,
                external_ids=(),
                external_references=(),
                conflict_candidates=conflict_ids,
                sources_used=sources_used,
                routed_to_review=True,
                silent_wrong_merge=False,
            )

        winner = same_family[0]
        return LinkDecision(
            mode=self.mode,
            mention_id=mention.mention_id,
            outcome=OUTCOME_LINKED,
            canonical_name=winner.canonical_name,
            external_ids=winner.external_ids,
            external_references=winner.external_references,
            conflict_candidates=(),
            sources_used=winner.sources,
            routed_to_review=False,
            silent_wrong_merge=False,
        )


def _mk_attack(
    entry_id: str,
    canonical_name: str,
    entity_type: str,
    external_id: str,
    aliases: tuple[str, ...] = (),
) -> KBEntry:
    """Create a synthetic pinned MITRE ATT&CK fixture entry (RFC 2606 URL)."""
    return KBEntry(
        entry_id=entry_id,
        source=SOURCE_ATTACK,
        source_version="19.2-synthetic",
        license_id="Apache-2.0",
        sha256_digest=_DIGEST_ATTACK,
        sha256_verified=True,
        canonical_name=canonical_name,
        entity_type=entity_type,
        external_id=external_id,
        external_url=f"https://attack.example.org/entities/{external_id}",
        aliases=aliases,
        offline_pinned=True,
    )


def _mk_malpedia(
    entry_id: str,
    canonical_name: str,
    entity_type: str,
    external_id: str,
    aliases: tuple[str, ...] = (),
    *,
    license_id: str = "CC-BY-SA-4.0",
    sha256_digest: str = _DIGEST_MALPEDIA,
    sha256_verified: bool = True,
    offline_pinned: bool = True,
) -> KBEntry:
    """Create a synthetic pinned Malpedia fixture entry (RFC 2606 URL)."""
    slug = external_id.split(":", 1)[-1]
    return KBEntry(
        entry_id=entry_id,
        source=SOURCE_MALPEDIA,
        source_version="2026-12-synthetic",
        license_id=license_id,
        sha256_digest=sha256_digest,
        sha256_verified=sha256_verified,
        canonical_name=canonical_name,
        entity_type=entity_type,
        external_id=external_id,
        external_url=f"https://malpedia.example.org/details/{slug}",
        aliases=aliases,
        offline_pinned=offline_pinned,
    )


def _mk_misp(
    entry_id: str,
    canonical_name: str,
    entity_type: str,
    external_id: str,
    aliases: tuple[str, ...] = (),
    *,
    license_id: str = "CC0-1.0",
    sha256_digest: str = _DIGEST_MISP,
    sha256_verified: bool = True,
    offline_pinned: bool = True,
) -> KBEntry:
    """Create a synthetic pinned MISP-galaxy fixture entry (RFC 2606 URL)."""
    slug = external_id.split(":", 1)[-1]
    return KBEntry(
        entry_id=entry_id,
        source=SOURCE_MISP_GALAXY,
        source_version="2026.12-synthetic",
        license_id=license_id,
        sha256_digest=sha256_digest,
        sha256_verified=sha256_verified,
        canonical_name=canonical_name,
        entity_type=entity_type,
        external_id=external_id,
        external_url=f"https://misp.example.org/galaxy/{slug}",
        aliases=aliases,
        offline_pinned=offline_pinned,
    )


def build_synthetic_scenarios() -> tuple[LinkingScenario, ...]:
    """Return the bundled deterministic RFC 2606 synthetic evaluation suite."""
    return (
        LinkingScenario(
            scenario_id="sc-01-attack-baseline-actor",
            title="ATT&CK-only baseline threat actor",
            category="attack_baseline",
            description="Actor present only in ATT&CK links identically in both modes.",
            entries=(
                _mk_attack(
                    "atk-9001",
                    "AuroraLynx",
                    ENTITY_THREAT_ACTOR,
                    "G9001",
                    aliases=("AL-9001", "Lynx Group"),
                ),
            ),
            mention=MentionQuery("m-01", "AL-9001", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(
                outcome=OUTCOME_LINKED,
                expected_external_ids=("G9001",),
                expected_canonical_name="AuroraLynx",
                expected_sources=(SOURCE_ATTACK,),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-02-attack-baseline-malware",
            title="ATT&CK-only baseline malware",
            category="attack_baseline",
            description="Malware present only in ATT&CK links identically in both modes.",
            entries=(
                _mk_attack(
                    "atk-9002",
                    "FrostBeacon",
                    ENTITY_MALWARE,
                    "S9002",
                    aliases=("FrostyB",),
                ),
            ),
            mention=MentionQuery("m-02", "frostyb", ENTITY_MALWARE),
            expected=ExpectedOutcome(
                outcome=OUTCOME_LINKED,
                expected_external_ids=("S9002",),
                expected_canonical_name="FrostBeacon",
                expected_sources=(SOURCE_ATTACK,),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-03-malpedia-only-malware",
            title="Malpedia-only malware family",
            category="external_kb_gain",
            description="Malware family absent from ATT&CK is recovered from Malpedia.",
            entries=(
                _mk_malpedia(
                    "mp-9003",
                    "win.cinder_drop",
                    ENTITY_MALWARE,
                    "malpedia:win.cinder_drop",
                    aliases=("CinderDrop", "CinderDropper"),
                ),
            ),
            mention=MentionQuery("m-03", "CinderDropper", ENTITY_MALWARE),
            expected=ExpectedOutcome(
                outcome=OUTCOME_LINKED,
                expected_external_ids=("malpedia:win.cinder_drop",),
                expected_canonical_name="win.cinder_drop",
                expected_sources=(SOURCE_MALPEDIA,),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-04-misp-only-actor",
            title="MISP-galaxy-only threat actor",
            category="external_kb_gain",
            description="Threat actor absent from ATT&CK is recovered from MISP galaxy.",
            entries=(
                _mk_misp(
                    "misp-9004",
                    "CobaltHeron",
                    ENTITY_THREAT_ACTOR,
                    "misp-galaxy:cobalt-heron",
                    aliases=("Heron Syndicate",),
                ),
            ),
            mention=MentionQuery("m-04", "Heron Syndicate", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(
                outcome=OUTCOME_LINKED,
                expected_external_ids=("misp-galaxy:cobalt-heron",),
                expected_canonical_name="CobaltHeron",
                expected_sources=(SOURCE_MISP_GALAXY,),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-05-cross-kb-type-conflict",
            title="Cross-KB entity-type conflict",
            category="conflict_type",
            description=(
                "Same surface form denotes a threat-actor in MISP galaxy and "
                "malware in Malpedia; must route to review without renaming."
            ),
            entries=(
                _mk_misp(
                    "misp-9005",
                    "DriftWave",
                    ENTITY_THREAT_ACTOR,
                    "misp-galaxy:driftwave",
                ),
                _mk_malpedia(
                    "mp-9005",
                    "DriftWave",
                    ENTITY_MALWARE,
                    "malpedia:win.driftwave",
                ),
            ),
            mention=MentionQuery("m-05", "driftwave", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(
                outcome=OUTCOME_REVIEW_TYPE_CONFLICT,
                expected_conflict_ids=("malpedia:win.driftwave", "misp-galaxy:driftwave"),
                expected_sources=(SOURCE_MALPEDIA, SOURCE_MISP_GALAXY),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-06-single-kb-family-mismatch",
            title="Single-KB cross-family mismatch",
            category="conflict_type",
            description=(
                "Actor mention matches only a malware entry in Malpedia; must "
                "route to type conflict review rather than cross-family rename."
            ),
            entries=(
                _mk_malpedia(
                    "mp-9006",
                    "GlassHammer",
                    ENTITY_MALWARE,
                    "malpedia:win.glasshammer",
                ),
            ),
            mention=MentionQuery("m-06", "GlassHammer", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(
                outcome=OUTCOME_REVIEW_TYPE_CONFLICT,
                expected_conflict_ids=("malpedia:win.glasshammer",),
                expected_sources=(SOURCE_MALPEDIA,),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-07-shared-ambiguous-alias",
            title="Shared ambiguous alias across KBs",
            category="conflict_ambiguous",
            description=(
                "Alias 'night-owl' is claimed by two distinct threat actors across "
                "ATT&CK and MISP galaxy; extended mode must route to review."
            ),
            entries=(
                _mk_attack(
                    "atk-9007",
                    "PineWarden",
                    ENTITY_THREAT_ACTOR,
                    "G9007",
                    aliases=("night-owl",),
                ),
                _mk_misp(
                    "misp-9007",
                    "CedarKite",
                    ENTITY_THREAT_ACTOR,
                    "misp-galaxy:cedar-kite",
                    aliases=("night-owl",),
                ),
            ),
            mention=MentionQuery("m-07", "night-owl", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(
                outcome=OUTCOME_REVIEW_AMBIGUOUS,
                expected_conflict_ids=("G9007", "misp-galaxy:cedar-kite"),
                expected_sources=(SOURCE_ATTACK, SOURCE_MISP_GALAXY),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-08-exact-overlap-merge-refs",
            title="Exact canonical actor overlap merges references",
            category="overlap_merge",
            description=(
                "Same canonical threat actor appears in ATT&CK and MISP galaxy; "
                "ATT&CK canonical name wins and both external references stay preserved."
            ),
            entries=(
                _mk_attack(
                    "atk-9008",
                    "QuartzFox",
                    ENTITY_THREAT_ACTOR,
                    "G9008",
                    aliases=("QFox",),
                ),
                _mk_misp(
                    "misp-9008",
                    "QuartzFox",
                    ENTITY_THREAT_ACTOR,
                    "misp-galaxy:quartz-fox",
                    aliases=("FoxUnit",),
                ),
            ),
            mention=MentionQuery("m-08", "QFox", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(
                outcome=OUTCOME_LINKED,
                expected_external_ids=("G9008", "misp-galaxy:quartz-fox"),
                expected_canonical_name="QuartzFox",
                expected_sources=(SOURCE_ATTACK, SOURCE_MISP_GALAXY),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-09-license-missing-rejected",
            title="Missing license rejected fail-closed",
            category="manifest_guard",
            description="External KB entry lacking license_id is rejected before indexing.",
            entries=(
                _mk_malpedia(
                    "mp-bad-license",
                    "UnlicensedDrop",
                    ENTITY_MALWARE,
                    "malpedia:win.unlicensed_drop",
                    license_id="",
                    sha256_digest=_DIGEST_BAD_LICENSE,
                ),
            ),
            mention=MentionQuery("m-09", "UnlicensedDrop", ENTITY_MALWARE),
            expected=ExpectedOutcome(outcome=OUTCOME_UNMATCHED),
            expected_manifest_rejections=(
                ("mp-bad-license", MANIFEST_REJECTED_MISSING_LICENSE),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-10-checksum-and-airgap-rejected",
            title="Unverified checksum and non-offline manifest rejected",
            category="manifest_guard",
            description=(
                "Entries with unverified SHA-256, malformed digest, or non-offline "
                "pinning fail closed and never enter the alias index."
            ),
            entries=(
                _mk_misp(
                    "misp-unverified-sha",
                    "UnverifiedActor",
                    ENTITY_THREAT_ACTOR,
                    "misp-galaxy:unverified-actor",
                    sha256_digest=_DIGEST_UNVERIFIED,
                    sha256_verified=False,
                ),
                _mk_malpedia(
                    "mp-bad-digest",
                    "UnverifiedActor",
                    ENTITY_MALWARE,
                    "malpedia:win.bad_digest",
                    sha256_digest="not-a-sha256",
                    sha256_verified=True,
                ),
                _mk_misp(
                    "misp-network-only",
                    "UnverifiedActor",
                    ENTITY_THREAT_ACTOR,
                    "misp-galaxy:network-only",
                    offline_pinned=False,
                ),
            ),
            mention=MentionQuery("m-10", "UnverifiedActor", ENTITY_THREAT_ACTOR),
            expected=ExpectedOutcome(outcome=OUTCOME_UNMATCHED),
            expected_manifest_rejections=(
                ("misp-unverified-sha", MANIFEST_REJECTED_UNVERIFIED_CHECKSUM),
                ("mp-bad-digest", MANIFEST_REJECTED_INVALID_CHECKSUM),
                ("misp-network-only", MANIFEST_REJECTED_NETWORK_SOURCE),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-11-malware-tool-overlap-preserved",
            title="Software-family tool/malware overlap preserves references",
            category="overlap_merge",
            description=(
                "AmberLoader is categorized as tool in ATT&CK and malware in Malpedia "
                "(same software family, mirroring pipeline/aliases.py); both external "
                "references are preserved."
            ),
            entries=(
                _mk_attack(
                    "atk-9011",
                    "AmberLoader",
                    ENTITY_TOOL,
                    "S9011",
                    aliases=("AmberLoad",),
                ),
                _mk_malpedia(
                    "mp-9011",
                    "AmberLoader",
                    ENTITY_MALWARE,
                    "malpedia:win.amber_loader",
                    aliases=("win.amber_loader",),
                ),
            ),
            mention=MentionQuery("m-11", "AmberLoad", ENTITY_MALWARE),
            expected=ExpectedOutcome(
                outcome=OUTCOME_LINKED,
                expected_external_ids=("S9011", "malpedia:win.amber_loader"),
                expected_canonical_name="AmberLoader",
                expected_sources=(SOURCE_ATTACK, SOURCE_MALPEDIA),
            ),
        ),
        LinkingScenario(
            scenario_id="sc-12-out-of-kb-freetext",
            title="Out-of-KB free-text entity stays unmatched",
            category="out_of_kb",
            description="Unknown entity absent from all KBs remains untouched.",
            entries=(
                _mk_attack("atk-9012", "KnownControl", ENTITY_TOOL, "S9012"),
            ),
            mention=MentionQuery("m-12", "LocalSandboxHelper", ENTITY_TOOL),
            expected=ExpectedOutcome(outcome=OUTCOME_UNMATCHED),
        ),
    )


def _require_str(mapping: Mapping[str, Any], key: str, *, allow_empty: bool = False) -> str:
    """Extract a required string field from *mapping* or raise ``ValueError``."""
    val = mapping.get(key)
    if not isinstance(val, str):
        raise ValueError(f"field {key!r} must be a string")
    if not allow_empty and not val.strip():
        raise ValueError(f"field {key!r} must be a non-empty string")
    return val


def _require_bool(mapping: Mapping[str, Any], key: str) -> bool:
    """Extract a required boolean field from *mapping* or raise ``ValueError``."""
    val = mapping.get(key)
    if not isinstance(val, bool):
        raise ValueError(f"field {key!r} must be a boolean")
    return val


def _parse_str_tuple(mapping: Mapping[str, Any], key: str) -> tuple[str, ...]:
    """Extract an optional list of strings from *mapping* as a tuple."""
    raw = mapping.get(key, [])
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"field {key!r} must be a list of strings")
    return tuple(raw)


def _parse_entry(raw: Any) -> KBEntry:
    """Validate and deserialize a single KB entry dictionary."""
    if not isinstance(raw, Mapping):
        raise ValueError("each KB entry must be a JSON object")
    offline_pinned = raw.get("offline_pinned", True)
    if not isinstance(offline_pinned, bool):
        raise ValueError("field 'offline_pinned' must be a boolean")
    return KBEntry(
        entry_id=_require_str(raw, "entry_id"),
        source=_require_str(raw, "source"),
        source_version=_require_str(raw, "source_version", allow_empty=True),
        license_id=_require_str(raw, "license_id", allow_empty=True),
        sha256_digest=_require_str(raw, "sha256_digest", allow_empty=True),
        sha256_verified=_require_bool(raw, "sha256_verified"),
        canonical_name=_require_str(raw, "canonical_name"),
        entity_type=_require_str(raw, "entity_type"),
        external_id=_require_str(raw, "external_id"),
        external_url=_require_str(raw, "external_url", allow_empty=True),
        aliases=_parse_str_tuple(raw, "aliases"),
        offline_pinned=offline_pinned,
    )


def _parse_scenario(raw: Any) -> LinkingScenario:
    """Validate and deserialize a single linking scenario dictionary."""
    if not isinstance(raw, Mapping):
        raise ValueError("each scenario must be a JSON object")
    entries_raw = raw.get("entries")
    if not isinstance(entries_raw, list):
        raise ValueError("scenario field 'entries' must be a list")
    mention_raw = raw.get("mention")
    if not isinstance(mention_raw, Mapping):
        raise ValueError("scenario field 'mention' must be an object")
    expected_raw = raw.get("expected")
    if not isinstance(expected_raw, Mapping):
        raise ValueError("scenario field 'expected' must be an object")

    mention = MentionQuery(
        mention_id=_require_str(mention_raw, "mention_id"),
        surface_form=_require_str(mention_raw, "surface_form"),
        entity_type=normalize_entity_type(_require_str(mention_raw, "entity_type")),
    )
    outcome = _require_str(expected_raw, "outcome")
    if outcome not in VALID_OUTCOMES:
        raise ValueError(f"unsupported expected outcome: {outcome!r}")
    canon_opt = expected_raw.get("expected_canonical_name")
    if canon_opt is not None and not isinstance(canon_opt, str):
        raise ValueError("field 'expected_canonical_name' must be a string or null")
    expected = ExpectedOutcome(
        outcome=outcome,
        expected_external_ids=_parse_str_tuple(expected_raw, "expected_external_ids"),
        expected_canonical_name=canon_opt,
        expected_conflict_ids=_parse_str_tuple(expected_raw, "expected_conflict_ids"),
        expected_sources=_parse_str_tuple(expected_raw, "expected_sources"),
    )
    rejections_raw = raw.get("expected_manifest_rejections", {})
    if not isinstance(rejections_raw, Mapping) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in rejections_raw.items()
    ):
        raise ValueError("field 'expected_manifest_rejections' must be a string map")

    return LinkingScenario(
        scenario_id=_require_str(raw, "scenario_id"),
        title=_require_str(raw, "title"),
        category=_require_str(raw, "category"),
        description=_require_str(raw, "description", allow_empty=True),
        entries=tuple(_parse_entry(item) for item in entries_raw),
        mention=mention,
        expected=expected,
        expected_manifest_rejections=tuple(sorted(rejections_raw.items())),
    )


def load_scenarios_payload(path: str | Path) -> tuple[str, tuple[LinkingScenario, ...]]:
    """Load and validate an archived JSON evaluation payload from *path*."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"input file does not exist or is not a regular file: {target}")
    if target.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds {MAX_INPUT_BYTES} byte limit: {target}")
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError("input payload root must be a JSON object")
    dataset_version = str(data.get("dataset_version") or "archived-dataset")
    raw_scenarios = data.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("input payload must contain a non-empty 'scenarios' list")
    scenarios = tuple(_parse_scenario(item) for item in raw_scenarios)
    seen_ids: set[str] = set()
    for sc in scenarios:
        if sc.scenario_id in seen_ids:
            raise ValueError(f"duplicate scenario_id: {sc.scenario_id!r}")
        seen_ids.add(sc.scenario_id)
    return dataset_version, scenarios


def _is_silent_wrong_merge(decision: LinkDecision, expected: ExpectedOutcome) -> bool:
    """Return True when *decision* silently linked a conflict or wrong entity."""
    if decision.outcome != OUTCOME_LINKED:
        return False
    if expected.outcome in REVIEW_OUTCOMES:
        return True
    if expected.outcome == OUTCOME_UNMATCHED:
        return True
    expected_set = set(expected.expected_external_ids)
    return not set(decision.external_ids).issubset(expected_set)


def _is_link_tp(decision: LinkDecision, expected: ExpectedOutcome, *, exact: bool) -> bool:
    """Return True when *decision* correctly linked to the expected identity."""
    if decision.outcome != OUTCOME_LINKED or expected.outcome != OUTCOME_LINKED:
        return False
    pred_set = set(decision.external_ids)
    exp_set = set(expected.expected_external_ids)
    if not pred_set:
        return False
    if exact:
        return pred_set == exp_set
    return bool(pred_set & exp_set) and pred_set.issubset(exp_set)


def _decisions_equivalent(left: LinkDecision, right: LinkDecision) -> bool:
    """Return True when two decisions agree on every order-invariant field."""
    return (
        left.outcome == right.outcome
        and left.canonical_name == right.canonical_name
        and left.external_ids == right.external_ids
        and left.external_references == right.external_references
        and left.conflict_candidates == right.conflict_candidates
        and left.sources_used == right.sources_used
        and left.routed_to_review == right.routed_to_review
    )


def _compute_mode_metrics(
    mode: str,
    decisions: Sequence[tuple[LinkDecision, ExpectedOutcome]],
    *,
    exact_match: bool,
) -> ModeMetrics:
    """Aggregate P/R/F1 and safety counts for one mode."""
    tp = 0
    fp = 0
    fn = 0
    silent_wrong = 0
    review_count = 0
    linked_count = 0
    unmatched_count = 0
    for decision, expected in decisions:
        if decision.routed_to_review:
            review_count += 1
        if decision.outcome == OUTCOME_LINKED:
            linked_count += 1
        if decision.outcome == OUTCOME_UNMATCHED:
            unmatched_count += 1
        if decision.silent_wrong_merge:
            silent_wrong += 1

        if expected.outcome == OUTCOME_LINKED:
            if _is_link_tp(decision, expected, exact=exact_match):
                tp += 1
            else:
                if decision.outcome == OUTCOME_LINKED:
                    fp += 1
                fn += 1
        elif decision.outcome == OUTCOME_LINKED:
            fp += 1

    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    f1 = _safe_ratio(2 * tp, 2 * tp + fp + fn)
    return ModeMetrics(
        mode=mode,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        silent_wrong_merge_count=silent_wrong,
        review_routing_count=review_count,
        linked_count=linked_count,
        unmatched_count=unmatched_count,
    )


def evaluate_external_kb_linking(
    input_path: str | Path | None = None,
    *,
    seed: int = 950,
) -> EvaluationReport:
    """Run the offline external KB entity-linking evaluation and return a report."""
    if input_path is None:
        dataset_version = DEFAULT_SYNTHETIC_DATASET_VERSION
        source = EVALUATION_SOURCE_SYNTHETIC
        scenarios = build_synthetic_scenarios()
    else:
        dataset_version, scenarios = load_scenarios_payload(input_path)
        source = EVALUATION_SOURCE_ARCHIVE

    rng = random.Random(seed)  # noqa: S311
    attack_only = frozenset({SOURCE_ATTACK})
    all_sources = frozenset(KNOWN_SOURCES)

    scenario_results: list[ScenarioResult] = []
    baseline_pairs: list[tuple[LinkDecision, ExpectedOutcome]] = []
    extended_pairs: list[tuple[LinkDecision, ExpectedOutcome]] = []

    conflict_correct = 0
    conflict_total = 0
    manifest_correct = 0
    manifest_total = 0
    refs_preserved = 0
    refs_total = 0
    order_invariant_count = 0

    for scenario in scenarios:
        base_idx = SourceTaggedAliasIndex(
            scenario.entries, allowed_sources=attack_only, mode=MODE_ATTACK_BASELINE
        )
        ext_idx = SourceTaggedAliasIndex(
            scenario.entries, allowed_sources=all_sources, mode=MODE_ATTACK_PLUS_EXTERNAL
        )

        raw_base = base_idx.resolve(scenario.mention)
        raw_ext = ext_idx.resolve(scenario.mention)

        base_decision = LinkDecision(
            mode=raw_base.mode,
            mention_id=raw_base.mention_id,
            outcome=raw_base.outcome,
            canonical_name=raw_base.canonical_name,
            external_ids=raw_base.external_ids,
            external_references=raw_base.external_references,
            conflict_candidates=raw_base.conflict_candidates,
            sources_used=raw_base.sources_used,
            routed_to_review=raw_base.routed_to_review,
            silent_wrong_merge=_is_silent_wrong_merge(raw_base, scenario.expected),
        )
        ext_decision = LinkDecision(
            mode=raw_ext.mode,
            mention_id=raw_ext.mention_id,
            outcome=raw_ext.outcome,
            canonical_name=raw_ext.canonical_name,
            external_ids=raw_ext.external_ids,
            external_references=raw_ext.external_references,
            conflict_candidates=raw_ext.conflict_candidates,
            sources_used=raw_ext.sources_used,
            routed_to_review=raw_ext.routed_to_review,
            silent_wrong_merge=_is_silent_wrong_merge(raw_ext, scenario.expected),
        )

        # Deterministic permutation check for order invariance.
        shuffled = list(scenario.entries)
        rng.shuffle(shuffled)
        ext_shuffled_decision = SourceTaggedAliasIndex(
            shuffled, allowed_sources=all_sources, mode=MODE_ATTACK_PLUS_EXTERNAL
        ).resolve(scenario.mention)
        order_ok = _decisions_equivalent(ext_decision, ext_shuffled_decision)
        if order_ok:
            order_invariant_count += 1

        # Link correctness.
        base_ok = (
            _is_link_tp(base_decision, scenario.expected, exact=False)
            if scenario.expected.outcome == OUTCOME_LINKED
            else base_decision.outcome == scenario.expected.outcome
        )
        ext_ok = (
            _is_link_tp(ext_decision, scenario.expected, exact=True)
            and (
                scenario.expected.expected_canonical_name is None
                or ext_decision.canonical_name
                == scenario.expected.expected_canonical_name
            )
            if scenario.expected.outcome == OUTCOME_LINKED
            else ext_decision.outcome == scenario.expected.outcome
        )

        # Conflict routing accuracy.
        conflict_ok = True
        if scenario.expected.outcome in REVIEW_OUTCOMES:
            conflict_total += 1
            conflict_ok = (
                ext_decision.outcome == scenario.expected.outcome
                and ext_decision.routed_to_review
                and set(ext_decision.conflict_candidates)
                == set(scenario.expected.expected_conflict_ids)
                and not ext_decision.silent_wrong_merge
            )
            if conflict_ok:
                conflict_correct += 1

        # Manifest rejection accuracy across all entries in the scenario.
        all_checks = tuple(
            validate_kb_entry_manifest(entry) for entry in scenario.entries
        )
        expected_rej = dict(scenario.expected_manifest_rejections)
        manifest_ok = True
        for chk in all_checks:
            if chk.entry_id in expected_rej:
                manifest_total += 1
                if not chk.accepted and chk.status == expected_rej[chk.entry_id]:
                    manifest_correct += 1
                else:
                    manifest_ok = False
            elif not chk.accepted:
                manifest_ok = False

        # External references preservation for multi-KB overlap merges.
        refs_ok = True
        if (
            scenario.expected.outcome == OUTCOME_LINKED
            and len(scenario.expected.expected_external_ids) > 1
        ):
            refs_total += 1
            got_refs = {ref.external_id for ref in ext_decision.external_references}
            exp_refs = set(scenario.expected.expected_external_ids)
            got_sources = set(ext_decision.sources_used)
            exp_sources = set(scenario.expected.expected_sources)
            refs_ok = (
                ext_decision.outcome == OUTCOME_LINKED
                and got_refs == exp_refs
                and got_sources == exp_sources
            )
            if refs_ok:
                refs_preserved += 1

        baseline_pairs.append((base_decision, scenario.expected))
        extended_pairs.append((ext_decision, scenario.expected))
        scenario_results.append(
            ScenarioResult(
                scenario_id=scenario.scenario_id,
                category=scenario.category,
                baseline=base_decision,
                extended=ext_decision,
                manifest_checks=all_checks,
                baseline_link_correct=base_ok,
                extended_link_correct=ext_ok,
                conflict_routing_correct=conflict_ok,
                manifest_rejection_correct=manifest_ok,
                external_refs_preserved=refs_ok,
                order_invariant=order_ok,
            )
        )

    base_metrics = _compute_mode_metrics(
        MODE_ATTACK_BASELINE, baseline_pairs, exact_match=False
    )
    ext_metrics = _compute_mode_metrics(
        MODE_ATTACK_PLUS_EXTERNAL, extended_pairs, exact_match=True
    )
    recall_gain = _round4(ext_metrics.recall - base_metrics.recall)
    f1_gain = _round4(ext_metrics.f1 - base_metrics.f1)
    conflict_acc = _safe_ratio(conflict_correct, conflict_total)
    manifest_acc = _safe_ratio(manifest_correct, manifest_total)
    refs_rate = _safe_ratio(refs_preserved, refs_total)
    order_rate = _safe_ratio(order_invariant_count, len(scenarios))

    all_invariants = (
        ext_metrics.silent_wrong_merge_count == 0
        and (conflict_total == 0 or conflict_correct == conflict_total)
        and (manifest_total == 0 or manifest_correct == manifest_total)
        and (refs_total == 0 or refs_preserved == refs_total)
        and order_invariant_count == len(scenarios)
    )

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        dataset_version=dataset_version,
        source=source,
        seed=seed,
        real_llm_executed=False,
        live_network_executed=False,
        scenario_count=len(scenarios),
        baseline_metrics=base_metrics,
        extended_metrics=ext_metrics,
        recall_gain=recall_gain,
        f1_gain=f1_gain,
        silent_wrong_merge_count=ext_metrics.silent_wrong_merge_count,
        conflict_review_routing_accuracy=conflict_acc,
        conflict_review_correct=conflict_correct,
        conflict_review_total=conflict_total,
        manifest_rejection_accuracy=manifest_acc,
        manifest_rejection_correct=manifest_correct,
        manifest_rejection_total=manifest_total,
        external_references_preservation_rate=refs_rate,
        external_references_preserved_count=refs_preserved,
        external_references_total=refs_total,
        order_invariance_rate=order_rate,
        order_invariant_count=order_invariant_count,
        all_invariants_met=all_invariants,
        scenarios=tuple(scenario_results),
    )


def render_markdown_report(report: EvaluationReport) -> str:
    """Render *report* as a concise Markdown summary table."""
    base = report.baseline_metrics
    ext = report.extended_metrics
    lines = [
        "# External KB Entity Linking Evaluation (#950)",
        "",
        f"- Dataset: `{report.dataset_version}` (`{report.source}`)",
        f"- Seed: `{report.seed}` | Scenarios: `{report.scenario_count}`",
        (
            f"- Offline guarantees: `live_network_executed={report.live_network_executed}`, "
            f"`real_llm_executed={report.real_llm_executed}`"
        ),
        f"- All invariants met: `{report.all_invariants_met}`",
        "",
        "## Mode comparison",
        "",
        "| Mode | TP | FP | FN | Precision | Recall | F1 | Silent wrong merges |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| `{base.mode}` | {base.true_positives} | {base.false_positives} | "
            f"{base.false_negatives} | {base.precision:.4f} | {base.recall:.4f} | "
            f"{base.f1:.4f} | {base.silent_wrong_merge_count} |"
        ),
        (
            f"| `{ext.mode}` | {ext.true_positives} | {ext.false_positives} | "
            f"{ext.false_negatives} | {ext.precision:.4f} | {ext.recall:.4f} | "
            f"{ext.f1:.4f} | {ext.silent_wrong_merge_count} |"
        ),
        "",
        "## Governance and safety metrics",
        "",
        f"- Recall gain (extended - baseline): `{report.recall_gain:+.4f}`",
        f"- F1 gain (extended - baseline): `{report.f1_gain:+.4f}`",
        f"- Extended silent wrong merges: `{report.silent_wrong_merge_count}`",
        (
            f"- Conflict review routing accuracy: "
            f"`{report.conflict_review_routing_accuracy:.4f}` "
            f"({report.conflict_review_correct}/{report.conflict_review_total})"
        ),
        (
            f"- Manifest rejection accuracy: "
            f"`{report.manifest_rejection_accuracy:.4f}` "
            f"({report.manifest_rejection_correct}/{report.manifest_rejection_total})"
        ),
        (
            f"- External references preservation: "
            f"`{report.external_references_preservation_rate:.4f}` "
            f"({report.external_references_preserved_count}/{report.external_references_total})"
        ),
        (
            f"- Order invariance: `{report.order_invariance_rate:.4f}` "
            f"({report.order_invariant_count}/{report.scenario_count})"
        ),
        "",
        "## Per-scenario outcomes",
        "",
        "| Scenario | Category | Baseline | Extended | Order inv. | Refs OK |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for sc in report.scenarios:
        lines.append(
            f"| `{sc.scenario_id}` | `{sc.category}` | `{sc.baseline.outcome}` | "
            f"`{sc.extended.outcome}` | `{sc.order_invariant}` | "
            f"`{sc.external_refs_preserved}` |"
        )
    lines.append("")
    return "\n".join(lines)
