# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation and verification harness for STIX 2.1 §2.9 ID profiles (#931).

Inspects the shipped ``pipeline/stix_ids.py`` module (read-only via ``ast``)
and compares three STIX identifier profiles strictly offline using Python
stdlib only (no network calls, no LLM calls, no third-party dependencies):

* ``opencti`` — the shipped default (ADR-0066): UUIDv5 in OpenCTI's/OASIS's
  SCO-reserved namespace without including the STIX object type in the hash.
* ``portable_uuidv5`` — a candidate deterministic portable profile: UUIDv5 in a
  dedicated CTIParsor-owned namespace hashing ``(type, canonical_key)`` for
  non-SCO objects (and the SCO namespace for SCO objects such as ``process``).
* ``portable_uuidv4`` — random RFC 4122 UUIDv4 for non-SCO objects (satisfies
  STIX 2.1 §2.9 SHOULD, trades determinism across re-exports).

Also provides a standalone STIX 2.1 §2.9 verifier that accepts any STIX 2.1
bundle and checks UUID format/version validity, cross-type UUID suffix sharing,
SCO-namespace misuse on non-SCOs (via provenance metadata or candidate
recomputation), duplicate IDs, and ADR-0090 baseline ID preservation.

This module never mutates ``pipeline/stix_ids.py``, never changes the default
``opencti`` profile, and defines no top-level ``*Error`` or ``*Exception``
classes.
"""
from __future__ import annotations

import ast
import json
import random
import re
import unicodedata
import uuid
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EVAL_SCHEMA_VERSION = "portable-stix-id-profile-eval/1"
DEFAULT_SOURCE = "synthetic_offline_fixture"
DEFAULT_SUITE_ID = "synthetic-portable-stix-id-profile-v1"
DEFAULT_SEED = 931
DEFAULT_PROFILE = "opencti"

PROFILES: tuple[str, ...] = ("opencti", "portable_uuidv5", "portable_uuidv4")

# STIX 2.1 §2.9 reserves this namespace exclusively for deterministic SCO IDs.
SCO_RESERVED_NAMESPACE = "00abedb4-aa42-466c-9c01-fed23315a9b7"

# Candidate CTIParsor-owned UUIDv5 namespace for offline evaluation only.
# Derived deterministically under RFC 4122 NAMESPACE_OID without embedding URLs.
PORTABLE_NAMESPACE_SEED = "ctiparsor:stix-id-profile:portable:v1"
PORTABLE_NAMESPACE = str(uuid.uuid5(uuid.NAMESPACE_OID, PORTABLE_NAMESPACE_SEED))

# STIX 2.1 Cyber-observable Object (SCO) types where §2.9 allows UUIDv5 under
# SCO_RESERVED_NAMESPACE when hashing ID-contributing properties.
STIX21_SCO_TYPES: frozenset[str] = frozenset(
    {
        "artifact",
        "autonomous-system",
        "directory",
        "domain-name",
        "email-addr",
        "email-message",
        "file",
        "ipv4-addr",
        "ipv6-addr",
        "mac-addr",
        "mutex",
        "network-traffic",
        "process",
        "software",
        "url",
        "user-account",
        "windows-registry-key",
        "x509-certificate",
    }
)

# OpenCTI name-only SDO types mirroring pipeline/stix_ids.py _BY_NAME.
OPENCTI_BY_NAME_TYPES: frozenset[str] = frozenset(
    {
        "malware",
        "tool",
        "campaign",
        "intrusion-set",
        "infrastructure",
        "vulnerability",
    }
)

NON_GOALS: tuple[str, ...] = (
    "Does not change the default opencti ID profile (ADR-0066).",
    "Does not modify pipeline/stix_ids.py, Stage 4, or baseline enrichment.",
    "Does not implement MISP export (#714) or TAXII server export (#701).",
    "Does not assign a permanent production namespace UUID.",
    "Does not run live LLM calls, model downloads, or network requests.",
)

# JavaScript String.prototype.trim set matching pipeline/stix_ids.py.
_JS_TRIM = "\t\n\x0b\x0c\r\u2028\u2029\ufeff" + "".join(
    chr(code) for code in range(0x10000) if unicodedata.category(chr(code)) == "Zs"
)

_STIX_TYPE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_LOWER_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_STIX_IDS_PATH = _REPO_ROOT / "pipeline" / "stix_ids.py"
_DEFAULT_STAGE4_PATH = _REPO_ROOT / "pipeline" / "stage4_stix_mapping.py"


def _norm(value: str) -> str:
    """Normalize a name string identically to OpenCTI's identifier helper."""
    return value.lower().strip()


def _js_trim(value: str) -> str:
    """Trim whitespace and line terminators matching JavaScript String.prototype.trim."""
    return value.strip(_JS_TRIM)


def _canonical_json(data: Mapping[str, Any]) -> str:
    """Serialize flat JSON mappings in RFC 8785-compatible canonical form."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _split_stix_id(stix_id: object) -> tuple[str, str] | None:
    """Split a STIX ID on the first ``--`` separator without backtracking regexes."""
    if not isinstance(stix_id, str):
        return None
    stix_type, sep, suffix = stix_id.partition("--")
    if not sep or not stix_type or not suffix:
        return None
    return stix_type, suffix


def _pseudo_uuidv4(rng: random.Random) -> str:
    """Generate a reproducible RFC 4122 UUIDv4 from an isolated PRNG instance."""
    value = rng.getrandbits(128)
    # Set version bits (0100) in octet 6 and RFC 4122 variant bits (10) in octet 8.
    value = (value & ~(0xF << 76)) | (0x4 << 76)
    value = (value & ~(0x3 << 62)) | (0x2 << 62)
    return str(uuid.UUID(int=value))


def _uuid5(namespace_str: str, payload: Mapping[str, Any]) -> str:
    """Compute a UUIDv5 string from a namespace UUID and canonical JSON payload."""
    return str(uuid.uuid5(uuid.UUID(namespace_str), _canonical_json(payload)))


def _require_str(raw: Mapping[str, Any], key: str) -> str:
    """Return a required non-empty string field or raise ValueError."""
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Expected non-empty string for field {key!r}")
    return value


def _optional_str(raw: Mapping[str, Any], key: str) -> str | None:
    """Return an optional string field (None when absent or None) or raise ValueError."""
    if key not in raw or raw[key] is None:
        return None
    value = raw[key]
    if not isinstance(value, str):
        raise ValueError(f"Expected string or null for field {key!r}")
    return value


@dataclass(frozen=True)
class IdSpec:
    """Specification of a single STIX object used to compare ID generation profiles."""

    label: str
    stix_type: str
    name: str | None = None
    mitre_id: str | None = None
    identity_class: str | None = None
    location_type: str = "Country"
    pattern: str | None = None
    command_line: str | None = None
    definition_type: str | None = None
    definition: str | None = None
    baseline_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this object specification to a JSON-compatible dictionary."""
        return {
            "label": self.label,
            "stix_type": self.stix_type,
            "name": self.name,
            "mitre_id": self.mitre_id,
            "identity_class": self.identity_class,
            "location_type": self.location_type,
            "pattern": self.pattern,
            "command_line": self.command_line,
            "definition_type": self.definition_type,
            "definition": self.definition,
            "baseline_id": self.baseline_id,
        }


@dataclass(frozen=True)
class ScenarioSpec:
    """Offline evaluation scenario bundling object specifications and context."""

    scenario_id: str
    description: str
    objects: tuple[IdSpec, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario specification to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "objects": [obj.to_dict() for obj in self.objects],
        }


@dataclass(frozen=True)
class GeneratedIdRecord:
    """Generated STIX ID and provenance metadata for one object under one profile."""

    label: str
    stix_type: str
    stix_id: str
    uuid_suffix: str
    uuid_version: int | None
    is_sco: bool
    preserved_from_baseline: bool
    namespace_used: str | None
    canonical_payload: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this generated ID record to a JSON-compatible dictionary."""
        return {
            "label": self.label,
            "stix_type": self.stix_type,
            "stix_id": self.stix_id,
            "uuid_suffix": self.uuid_suffix,
            "uuid_version": self.uuid_version,
            "is_sco": self.is_sco,
            "preserved_from_baseline": self.preserved_from_baseline,
            "namespace_used": self.namespace_used,
            "canonical_payload": self.canonical_payload,
        }


@dataclass(frozen=True)
class VerificationFinding:
    """Single STIX 2.1 §2.9 verification finding for an object or collision group."""

    rule_id: str
    severity: str
    stix_id: str
    stix_type: str
    message: str
    detection_method: str
    related_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "stix_id": self.stix_id,
            "stix_type": self.stix_type,
            "message": self.message,
            "detection_method": self.detection_method,
            "related_ids": list(self.related_ids),
        }


@dataclass(frozen=True)
class BundleVerificationResult:
    """Aggregated STIX 2.1 §2.9 verification summary for a single bundle."""

    object_count: int
    sco_count: int
    non_sco_count: int
    uuid_version_counts: dict[str, int]
    invalid_format_count: int
    invalid_uuid_version_count: int
    duplicate_id_count: int
    sco_namespace_misuse_count: int
    cross_type_uuid_collision_count: int
    non_sco_v4_should_warning_count: int
    must_not_violation_count: int
    should_warning_count: int
    must_not_pass: bool
    findings: tuple[VerificationFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this bundle verification result to a JSON-compatible dictionary."""
        return {
            "object_count": self.object_count,
            "sco_count": self.sco_count,
            "non_sco_count": self.non_sco_count,
            "uuid_version_counts": dict(self.uuid_version_counts),
            "invalid_format_count": self.invalid_format_count,
            "invalid_uuid_version_count": self.invalid_uuid_version_count,
            "duplicate_id_count": self.duplicate_id_count,
            "sco_namespace_misuse_count": self.sco_namespace_misuse_count,
            "cross_type_uuid_collision_count": self.cross_type_uuid_collision_count,
            "non_sco_v4_should_warning_count": self.non_sco_v4_should_warning_count,
            "must_not_violation_count": self.must_not_violation_count,
            "should_warning_count": self.should_warning_count,
            "must_not_pass": self.must_not_pass,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class DeterminismCheckResult:
    """Comparison of generated IDs across two independent exports of the same report."""

    export_1_count: int
    export_2_count: int
    identical_id_count: int
    changed_id_count: int
    preservation_rate: float
    deterministic: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this determinism check result to a JSON-compatible dictionary."""
        return {
            "export_1_count": self.export_1_count,
            "export_2_count": self.export_2_count,
            "identical_id_count": self.identical_id_count,
            "changed_id_count": self.changed_id_count,
            "preservation_rate": self.preservation_rate,
            "deterministic": self.deterministic,
        }


@dataclass(frozen=True)
class EnrichmentCheckResult:
    """ADR-0090 enrichment preservation check for incoming baseline STIX IDs."""

    baseline_object_count: int
    preserved_verbatim_count: int
    mutated_or_dropped_count: int
    preservation_rate: float
    adr_0090_preserved: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this enrichment preservation result to a JSON-compatible dictionary."""
        return {
            "baseline_object_count": self.baseline_object_count,
            "preserved_verbatim_count": self.preserved_verbatim_count,
            "mutated_or_dropped_count": self.mutated_or_dropped_count,
            "preservation_rate": self.preservation_rate,
            "adr_0090_preserved": self.adr_0090_preserved,
        }


@dataclass(frozen=True)
class ProfileTradeoff:
    """Structured trade-off matrix row comparing one STIX ID profile."""

    profile: str
    is_default: bool
    uuid_version_non_sco: str
    namespace_non_sco: str
    hashes_stix_type: bool
    consumer_compatibility: str
    determinism_across_reexports: str
    diffability: str
    stix_2_9_must_not_compliant: bool
    stix_2_9_should_uuidv4: bool
    migration_cost: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this trade-off row to a JSON-compatible dictionary."""
        return {
            "profile": self.profile,
            "is_default": self.is_default,
            "uuid_version_non_sco": self.uuid_version_non_sco,
            "namespace_non_sco": self.namespace_non_sco,
            "hashes_stix_type": self.hashes_stix_type,
            "consumer_compatibility": self.consumer_compatibility,
            "determinism_across_reexports": self.determinism_across_reexports,
            "diffability": self.diffability,
            "stix_2_9_must_not_compliant": self.stix_2_9_must_not_compliant,
            "stix_2_9_should_uuidv4": self.stix_2_9_should_uuidv4,
            "migration_cost": self.migration_cost,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class ScenarioProfileResult:
    """Verification, determinism, and enrichment metrics for one scenario and profile."""

    scenario_id: str
    description: str
    verification: BundleVerificationResult
    determinism: DeterminismCheckResult
    enrichment: EnrichmentCheckResult
    generated_ids: tuple[GeneratedIdRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario result to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "verification": self.verification.to_dict(),
            "determinism": self.determinism.to_dict(),
            "enrichment": self.enrichment.to_dict(),
            "generated_ids": [r.to_dict() for r in self.generated_ids],
        }


@dataclass(frozen=True)
class ProfileEvaluation:
    """Aggregated offline evaluation metrics for one STIX ID profile."""

    profile: str
    total_objects: int
    sco_objects: int
    non_sco_objects: int
    total_must_not_violations: int
    total_sco_namespace_misuse: int
    total_cross_type_collisions: int
    total_invalid_format: int
    total_invalid_uuid_version: int
    total_duplicate_ids: int
    total_should_warnings: int
    overall_must_not_pass: bool
    determinism_identical_count: int
    determinism_total_count: int
    determinism_rate: float
    enrichment_preserved_count: int
    enrichment_total_count: int
    enrichment_preservation_rate: float
    scenarios: tuple[ScenarioProfileResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this profile evaluation summary to a JSON-compatible dictionary."""
        return {
            "profile": self.profile,
            "total_objects": self.total_objects,
            "sco_objects": self.sco_objects,
            "non_sco_objects": self.non_sco_objects,
            "total_must_not_violations": self.total_must_not_violations,
            "total_sco_namespace_misuse": self.total_sco_namespace_misuse,
            "total_cross_type_collisions": self.total_cross_type_collisions,
            "total_invalid_format": self.total_invalid_format,
            "total_invalid_uuid_version": self.total_invalid_uuid_version,
            "total_duplicate_ids": self.total_duplicate_ids,
            "total_should_warnings": self.total_should_warnings,
            "overall_must_not_pass": self.overall_must_not_pass,
            "determinism_identical_count": self.determinism_identical_count,
            "determinism_total_count": self.determinism_total_count,
            "determinism_rate": self.determinism_rate,
            "enrichment_preserved_count": self.enrichment_preserved_count,
            "enrichment_total_count": self.enrichment_total_count,
            "enrichment_preservation_rate": self.enrichment_preservation_rate,
            "scenarios": [s.to_dict() for s in self.scenarios],
        }


@dataclass(frozen=True)
class ShippedStixIdsInspection:
    """Read-only AST inspection of the shipped ``pipeline/stix_ids.py`` implementation."""

    stix_ids_path: str
    oasis_namespace: str | None
    uses_sco_reserved_namespace: bool
    by_name_types: tuple[str, ...]
    public_functions: tuple[str, ...]
    gen_hashes_stix_type: bool
    incident_departs_from_opencti: bool
    stage4_call_site_count: int
    stage4_calls_by_function: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this shipped-code inspection to a JSON-compatible dictionary."""
        return {
            "stix_ids_path": self.stix_ids_path,
            "oasis_namespace": self.oasis_namespace,
            "uses_sco_reserved_namespace": self.uses_sco_reserved_namespace,
            "by_name_types": list(self.by_name_types),
            "public_functions": list(self.public_functions),
            "gen_hashes_stix_type": self.gen_hashes_stix_type,
            "incident_departs_from_opencti": self.incident_departs_from_opencti,
            "stage4_call_site_count": self.stage4_call_site_count,
            "stage4_calls_by_function": dict(self.stage4_calls_by_function),
        }


@dataclass(frozen=True)
class PortableStixIdProfileReport:
    """Top-level offline evaluation report for Issue #931."""

    schema_version: str
    suite_id: str
    source: str
    seed: int
    real_llm_executed: bool
    portable_namespace_candidate: str
    sco_reserved_namespace: str
    non_goals: tuple[str, ...]
    shipped_inspection: ShippedStixIdsInspection
    profiles: dict[str, ProfileEvaluation]
    tradeoff_matrix: tuple[ProfileTradeoff, ...]
    arbitrary_bundle_check: BundleVerificationResult | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "suite_id": self.suite_id,
            "source": self.source,
            "seed": self.seed,
            "real_llm_executed": self.real_llm_executed,
            "portable_namespace_candidate": self.portable_namespace_candidate,
            "sco_reserved_namespace": self.sco_reserved_namespace,
            "non_goals": list(self.non_goals),
            "shipped_inspection": self.shipped_inspection.to_dict(),
            "profiles": {name: ev.to_dict() for name, ev in self.profiles.items()},
            "tradeoff_matrix": [row.to_dict() for row in self.tradeoff_matrix],
            "arbitrary_bundle_check": (
                self.arbitrary_bundle_check.to_dict()
                if self.arbitrary_bundle_check is not None
                else None
            ),
        }


def inspect_shipped_stix_ids(
    stix_ids_path: Path | None = None,
    stage4_path: Path | None = None,
) -> ShippedStixIdsInspection:
    """Inspect ``pipeline/stix_ids.py`` and ``pipeline/stage4_stix_mapping.py`` via AST.

    Reads the files strictly read-only without importing ``stix2`` or any other
    non-stdlib module.
    """
    target = stix_ids_path or _DEFAULT_STIX_IDS_PATH
    stage4 = stage4_path or _DEFAULT_STAGE4_PATH

    if not target.is_file():
        return ShippedStixIdsInspection(
            stix_ids_path=str(target),
            oasis_namespace=None,
            uses_sco_reserved_namespace=False,
            by_name_types=(),
            public_functions=(),
            gen_hashes_stix_type=False,
            incident_departs_from_opencti=False,
            stage4_call_site_count=0,
            stage4_calls_by_function={},
        )

    source_text = target.read_text(encoding="utf-8")
    tree = ast.parse(source_text, filename=str(target))

    oasis_ns: str | None = None
    by_name: list[str] = []
    public_funcs: list[str] = []
    gen_hashes_type = False
    incident_departs = False

    for node in tree.body:
        if isinstance(node, ast.Assign):
            for assign_target in node.targets:
                if isinstance(assign_target, ast.Name) and assign_target.id == "OASIS_NAMESPACE":
                    if (
                        isinstance(node.value, ast.Call)
                        and node.value.args
                        and isinstance(node.value.args[0], ast.Constant)
                        and isinstance(node.value.args[0].value, str)
                    ):
                        oasis_ns = node.value.args[0].value
                elif isinstance(assign_target, ast.Name) and assign_target.id == "_BY_NAME":
                    if (
                        isinstance(node.value, ast.Call)
                        and node.value.args
                        and isinstance(node.value.args[0], ast.Set)
                    ):
                        for elt in node.value.args[0].elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                by_name.append(elt.value)
        elif isinstance(node, ast.FunctionDef):
            if not node.name.startswith("_"):
                public_funcs.append(node.name)
            if node.name == "_gen":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                        if sub.func.attr == "uuid5":
                            for arg in sub.args[1:]:
                                for inner in ast.walk(arg):
                                    if isinstance(inner, ast.Name) and inner.id == "stix_type":
                                        gen_hashes_type = True
            elif node.name == "incident_id":
                doc = ast.get_docstring(node) or ""
                if "NOT match OpenCTI" in doc or "does not match OpenCTI" in doc.lower():
                    incident_departs = True

    call_counts: Counter[str] = Counter()
    if stage4.is_file():
        s4_tree = ast.parse(stage4.read_text(encoding="utf-8"), filename=str(stage4))
        for sub in ast.walk(s4_tree):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if isinstance(sub.func.value, ast.Name) and sub.func.value.id == "stix_ids":
                    call_counts[sub.func.attr] += 1

    return ShippedStixIdsInspection(
        stix_ids_path=str(target.relative_to(_REPO_ROOT)) if target.is_relative_to(_REPO_ROOT) else str(target),
        oasis_namespace=oasis_ns,
        uses_sco_reserved_namespace=(oasis_ns == SCO_RESERVED_NAMESPACE),
        by_name_types=tuple(sorted(by_name)),
        public_functions=tuple(sorted(public_funcs)),
        gen_hashes_stix_type=gen_hashes_type,
        incident_departs_from_opencti=incident_departs,
        stage4_call_site_count=sum(call_counts.values()),
        stage4_calls_by_function=dict(sorted(call_counts.items())),
    )


def opencti_payload_for_spec(spec: IdSpec) -> dict[str, str]:
    """Build the exact OpenCTI canonical payload dictionary for ``spec``.

    Mirrors every rule in ``pipeline/stix_ids.py``.
    """
    stix_type = spec.stix_type
    if stix_type == "threat-actor":
        if spec.name is None:
            raise ValueError(f"threat-actor {spec.label!r} requires name")
        return {"name": _norm(spec.name), "opencti_type": "Threat-Actor-Group"}
    if stix_type in OPENCTI_BY_NAME_TYPES:
        if spec.name is None:
            raise ValueError(f"{stix_type} {spec.label!r} requires name")
        return {"name": _norm(spec.name)}
    if stix_type == "attack-pattern":
        mitre_id = (spec.mitre_id or "").strip()
        if mitre_id and not mitre_id.upper().startswith("CAPEC-"):
            return {"x_mitre_id": _norm(mitre_id)}
        if spec.name is None:
            raise ValueError(f"attack-pattern {spec.label!r} requires name or ATT&CK id")
        return {"name": _norm(spec.name)}
    if stix_type == "course-of-action":
        mitre_id = (spec.mitre_id or "").strip()
        if mitre_id:
            return {"x_mitre_id": _norm(mitre_id)}
        if spec.name is None:
            raise ValueError(f"course-of-action {spec.label!r} requires name or ATT&CK id")
        return {"name": _norm(spec.name)}
    if stix_type == "identity":
        if spec.name is None or spec.identity_class is None:
            raise ValueError(f"identity {spec.label!r} requires name and identity_class")
        return {"name": _norm(spec.name), "identity_class": spec.identity_class.lower()}
    if stix_type == "location":
        if spec.name is None:
            raise ValueError(f"location {spec.label!r} requires name")
        return {"name": _norm(spec.name), "x_opencti_location_type": spec.location_type}
    if stix_type == "indicator":
        if spec.pattern is None:
            raise ValueError(f"indicator {spec.label!r} requires pattern")
        return {"pattern": spec.pattern.strip()}
    if stix_type == "process":
        if spec.command_line is None:
            raise ValueError(f"process {spec.label!r} requires command_line")
        return {"command_line": _js_trim(spec.command_line)}
    if stix_type == "marking-definition":
        if spec.definition_type is None or spec.definition is None:
            raise ValueError(
                f"marking-definition {spec.label!r} requires definition_type and definition"
            )
        return {"definition_type": spec.definition_type, "definition": spec.definition}
    if stix_type == "incident":
        if spec.name is None:
            raise ValueError(f"incident {spec.label!r} requires name")
        return {"name": _norm(spec.name)}
    raise ValueError(f"No OpenCTI ID rule for STIX type {stix_type!r}")


def _canonical_key_for_portable(spec: IdSpec) -> dict[str, str]:
    """Build the type-scoped canonical payload for the candidate ``portable_uuidv5`` profile."""
    base = opencti_payload_for_spec(spec)
    return {"stix_type": spec.stix_type, **base}


def generate_object_id(
    spec: IdSpec,
    profile: str,
    *,
    rng: random.Random | None = None,
    portable_namespace: str = PORTABLE_NAMESPACE,
) -> GeneratedIdRecord:
    """Generate a STIX object ID under ``profile``, honoring ADR-0090 baseline IDs."""
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile {profile!r}; expected one of {PROFILES}")

    is_sco = spec.stix_type in STIX21_SCO_TYPES

    if spec.baseline_id is not None:
        parts = _split_stix_id(spec.baseline_id)
        suffix = parts[1] if parts is not None else ""
        ver: int | None = None
        if parts is not None:
            try:
                ver = uuid.UUID(suffix).version
            except ValueError:
                ver = None
        return GeneratedIdRecord(
            label=spec.label,
            stix_type=spec.stix_type,
            stix_id=spec.baseline_id,
            uuid_suffix=suffix,
            uuid_version=ver,
            is_sco=is_sco,
            preserved_from_baseline=True,
            namespace_used=None,
            canonical_payload=None,
        )

    if profile == "opencti":
        payload = opencti_payload_for_spec(spec)
        suffix = _uuid5(SCO_RESERVED_NAMESPACE, payload)
        return GeneratedIdRecord(
            label=spec.label,
            stix_type=spec.stix_type,
            stix_id=f"{spec.stix_type}--{suffix}",
            uuid_suffix=suffix,
            uuid_version=5,
            is_sco=is_sco,
            preserved_from_baseline=False,
            namespace_used=SCO_RESERVED_NAMESPACE,
            canonical_payload=dict(payload),
        )

    if profile == "portable_uuidv5":
        if is_sco:
            # STIX 2.1 §2.9 permits deterministic UUIDv5 in the OASIS SCO namespace for SCOs.
            payload = opencti_payload_for_spec(spec)
            ns_used = SCO_RESERVED_NAMESPACE
        else:
            payload = _canonical_key_for_portable(spec)
            ns_used = portable_namespace
        suffix = _uuid5(ns_used, payload)
        return GeneratedIdRecord(
            label=spec.label,
            stix_type=spec.stix_type,
            stix_id=f"{spec.stix_type}--{suffix}",
            uuid_suffix=suffix,
            uuid_version=5,
            is_sco=is_sco,
            preserved_from_baseline=False,
            namespace_used=ns_used,
            canonical_payload=dict(payload),
        )

    # profile == "portable_uuidv4"
    active_rng = rng if rng is not None else random.Random(DEFAULT_SEED)  # noqa: S311
    if is_sco:
        # SCOs keep deterministic §2.9 SCO namespace UUIDv5; non-SCOs receive UUIDv4.
        payload = opencti_payload_for_spec(spec)
        suffix = _uuid5(SCO_RESERVED_NAMESPACE, payload)
        return GeneratedIdRecord(
            label=spec.label,
            stix_type=spec.stix_type,
            stix_id=f"{spec.stix_type}--{suffix}",
            uuid_suffix=suffix,
            uuid_version=5,
            is_sco=True,
            preserved_from_baseline=False,
            namespace_used=SCO_RESERVED_NAMESPACE,
            canonical_payload=dict(payload),
        )

    suffix = _pseudo_uuidv4(active_rng)
    return GeneratedIdRecord(
        label=spec.label,
        stix_type=spec.stix_type,
        stix_id=f"{spec.stix_type}--{suffix}",
        uuid_suffix=suffix,
        uuid_version=4,
        is_sco=False,
        preserved_from_baseline=False,
        namespace_used=None,
        canonical_payload=None,
    )


def _spec_to_bundle_object(spec: IdSpec, record: GeneratedIdRecord) -> dict[str, Any]:
    """Convert a generated ID record and spec into a minimal STIX 2.1 object dict."""
    obj: dict[str, Any] = {"type": spec.stix_type, "id": record.stix_id}
    if spec.name is not None:
        obj["name"] = spec.name
    if spec.identity_class is not None:
        obj["identity_class"] = spec.identity_class
    if spec.location_type and spec.stix_type == "location":
        obj["x_opencti_location_type"] = spec.location_type
    if spec.pattern is not None:
        obj["pattern"] = spec.pattern
    if spec.command_line is not None:
        obj["command_line"] = spec.command_line
    if spec.definition_type is not None:
        obj["definition_type"] = spec.definition_type
    if spec.definition is not None:
        obj["definition"] = spec.definition
    if spec.mitre_id is not None:
        source_name = "capec" if spec.mitre_id.strip().upper().startswith("CAPEC-") else "mitre-attack"
        obj["external_references"] = [{"source_name": source_name, "external_id": spec.mitre_id}]
    return obj


def _candidate_sco_namespace_ids(obj: Mapping[str, Any]) -> set[str]:
    """Compute candidate OpenCTI UUIDv5 suffixes under the SCO namespace for probing."""
    stix_type = obj.get("type")
    if not isinstance(stix_type, str) or stix_type in STIX21_SCO_TYPES:
        return set()

    candidates: list[dict[str, str]] = []
    name = obj.get("name")
    if isinstance(name, str) and name.strip():
        norm_name = _norm(name)
        if stix_type == "threat-actor":
            candidates.append({"name": norm_name, "opencti_type": "Threat-Actor-Group"})
        elif stix_type in OPENCTI_BY_NAME_TYPES or stix_type == "incident":
            candidates.append({"name": norm_name})
        elif stix_type in ("attack-pattern", "course-of-action"):
            candidates.append({"name": norm_name})
        elif stix_type == "identity":
            id_class = obj.get("identity_class")
            if isinstance(id_class, str) and id_class.strip():
                candidates.append({"name": norm_name, "identity_class": id_class.lower()})
        elif stix_type == "location":
            loc_type = obj.get("x_opencti_location_type")
            if isinstance(loc_type, str) and loc_type.strip():
                candidates.append({"name": norm_name, "x_opencti_location_type": loc_type})
            candidates.append({"name": norm_name, "x_opencti_location_type": "Country"})

    ext_refs = obj.get("external_references")
    if isinstance(ext_refs, list) and stix_type in ("attack-pattern", "course-of-action"):
        for ref in ext_refs:
            if not isinstance(ref, Mapping):
                continue
            ext_id = ref.get("external_id")
            src = ref.get("source_name")
            if isinstance(ext_id, str) and ext_id.strip():
                if stix_type == "attack-pattern":
                    if isinstance(src, str) and src.lower().startswith("mitre-"):
                        candidates.append({"x_mitre_id": _norm(ext_id)})
                else:
                    candidates.append({"x_mitre_id": _norm(ext_id)})

    if stix_type == "indicator":
        pattern = obj.get("pattern")
        if isinstance(pattern, str) and pattern.strip():
            candidates.append({"pattern": pattern.strip()})

    if stix_type == "marking-definition":
        def_type = obj.get("definition_type")
        defn = obj.get("definition")
        if isinstance(def_type, str) and isinstance(defn, str):
            candidates.append({"definition_type": def_type, "definition": defn})

    return {_uuid5(SCO_RESERVED_NAMESPACE, payload) for payload in candidates}


def verify_bundle_stix_2_9(
    bundle_objects: Sequence[Mapping[str, Any]],
    *,
    namespace_provenance: Mapping[str, str | None] | None = None,
    probe_sco_namespace: bool = True,
) -> BundleVerificationResult:
    """Verify a STIX 2.1 bundle's object IDs against §2.9 rules.

    Checks:
    1. ``format_invalid`` (MUST NOT): malformed ``<type>--<uuid>`` or uppercase UUID.
    2. ``uuid_version_invalid`` (MUST NOT): UUID version not in ``{4, 5}``.
    3. ``duplicate_id`` (MUST NOT): exact same full ID repeated in the bundle.
    4. ``sco_namespace_on_non_sco`` (MUST NOT): non-SCO UUIDv5 derived in the
       SCO-reserved namespace ``00abedb4-aa42-466c-9c01-fed23315a9b7`` (detected
       via ``namespace_provenance`` when supplied, or candidate recomputation
       from object properties for arbitrary external bundles).
    5. ``cross_type_uuid_collision`` (MUST NOT): same UUID suffix reused across
       distinct STIX types (e.g. ``malware--X`` and ``tool--X``).
    6. ``sdo_should_use_uuidv4`` (SHOULD warning, STIX validator ``{103}``):
       non-SCO objects carrying UUIDv5 instead of UUIDv4.
    """
    findings: list[VerificationFinding] = []
    version_counts: Counter[str] = Counter()
    seen_ids: Counter[str] = Counter()
    types_by_suffix: dict[str, dict[str, str]] = defaultdict(dict)

    sco_count = 0
    non_sco_count = 0
    invalid_format = 0
    invalid_version = 0
    duplicate_ids = 0
    sco_ns_misuse = 0
    should_v4_warnings = 0

    for obj in bundle_objects:
        if not isinstance(obj, Mapping):
            invalid_format += 1
            findings.append(
                VerificationFinding(
                    rule_id="format_invalid",
                    severity="error",
                    stix_id="<non-mapping>",
                    stix_type="<unknown>",
                    message="Bundle entry is not a JSON object mapping.",
                    detection_method="format_check",
                )
            )
            continue

        obj_type = obj.get("type")
        obj_id = obj.get("id")
        type_str = obj_type if isinstance(obj_type, str) else "<missing>"
        id_str = obj_id if isinstance(obj_id, str) else "<missing>"
        is_sco = isinstance(obj_type, str) and obj_type in STIX21_SCO_TYPES

        if is_sco:
            sco_count += 1
        else:
            non_sco_count += 1

        if not isinstance(obj_id, str) or not isinstance(obj_type, str):
            invalid_format += 1
            findings.append(
                VerificationFinding(
                    rule_id="format_invalid",
                    severity="error",
                    stix_id=id_str,
                    stix_type=type_str,
                    message="Object is missing string 'type' or 'id' field.",
                    detection_method="format_check",
                )
            )
            continue

        seen_ids[id_str] += 1

        parts = _split_stix_id(id_str)
        if parts is None:
            invalid_format += 1
            findings.append(
                VerificationFinding(
                    rule_id="format_invalid",
                    severity="error",
                    stix_id=id_str,
                    stix_type=type_str,
                    message="STIX ID does not match '<type>--<uuid>'.",
                    detection_method="format_check",
                )
            )
            continue

        id_type, suffix = parts
        if id_type != obj_type or not _STIX_TYPE_RE.fullmatch(id_type) or not _LOWER_UUID_RE.fullmatch(suffix):
            invalid_format += 1
            findings.append(
                VerificationFinding(
                    rule_id="format_invalid",
                    severity="error",
                    stix_id=id_str,
                    stix_type=type_str,
                    message="STIX ID type prefix mismatch, invalid type name, or non-lowercase UUID.",
                    detection_method="format_check",
                )
            )
            continue

        try:
            parsed_uuid = uuid.UUID(suffix)
        except ValueError:
            invalid_format += 1
            findings.append(
                VerificationFinding(
                    rule_id="format_invalid",
                    severity="error",
                    stix_id=id_str,
                    stix_type=type_str,
                    message="STIX ID suffix is not a valid RFC 4122 UUID.",
                    detection_method="format_check",
                )
            )
            continue

        types_by_suffix[suffix].setdefault(obj_type, id_str)
        ver = parsed_uuid.version
        version_counts[str(ver) if ver is not None else "unknown"] += 1

        if ver not in (4, 5):
            invalid_version += 1
            findings.append(
                VerificationFinding(
                    rule_id="uuid_version_invalid",
                    severity="error",
                    stix_id=id_str,
                    stix_type=type_str,
                    message=f"UUID version {ver} is not allowed under STIX 2.1 §2.9 (expected 4 or 5).",
                    detection_method="uuid_version_check",
                )
            )
            continue

        if not is_sco and ver == 5:
            should_v4_warnings += 1
            findings.append(
                VerificationFinding(
                    rule_id="sdo_should_use_uuidv4",
                    severity="warning",
                    stix_id=id_str,
                    stix_type=type_str,
                    message="Non-SCO object uses UUIDv5 instead of UUIDv4 (§2.9 SHOULD / validator {103}).",
                    detection_method="uuid_version_check",
                )
            )

            detected_method: str | None = None
            if namespace_provenance is not None and id_str in namespace_provenance:
                if namespace_provenance[id_str] == SCO_RESERVED_NAMESPACE:
                    detected_method = "provenance"
            elif probe_sco_namespace:
                if suffix in _candidate_sco_namespace_ids(obj):
                    detected_method = "candidate_recompute"

            if detected_method is not None:
                sco_ns_misuse += 1
                findings.append(
                    VerificationFinding(
                        rule_id="sco_namespace_on_non_sco",
                        severity="error",
                        stix_id=id_str,
                        stix_type=type_str,
                        message=(
                            "Non-SCO UUIDv5 uses the SCO-reserved namespace "
                            f"{SCO_RESERVED_NAMESPACE} (§2.9 MUST NOT)."
                        ),
                        detection_method=detected_method,
                    )
                )

    for dup_id, count in sorted(seen_ids.items()):
        if count > 1:
            duplicate_ids += 1
            dup_parts = _split_stix_id(dup_id)
            dup_type = dup_parts[0] if dup_parts is not None else "<unknown>"
            findings.append(
                VerificationFinding(
                    rule_id="duplicate_id",
                    severity="error",
                    stix_id=dup_id,
                    stix_type=dup_type,
                    message=f"Exact STIX ID appears {count} times in the bundle.",
                    detection_method="duplicate_check",
                )
            )

    cross_type_collisions = 0
    for suffix, type_map in sorted(types_by_suffix.items()):
        if len(type_map) > 1:
            cross_type_collisions += 1
            related = tuple(type_map[t] for t in sorted(type_map))
            first_type = sorted(type_map)[0]
            findings.append(
                VerificationFinding(
                    rule_id="cross_type_uuid_collision",
                    severity="error",
                    stix_id=related[0],
                    stix_type=first_type,
                    message=(
                        f"UUID suffix {suffix} is reused across distinct STIX types: "
                        f"{', '.join(sorted(type_map))} (§2.9 MUST NOT)."
                    ),
                    detection_method="suffix_collision_check",
                    related_ids=related,
                )
            )

    must_not_total = (
        invalid_format
        + invalid_version
        + duplicate_ids
        + sco_ns_misuse
        + cross_type_collisions
    )

    return BundleVerificationResult(
        object_count=len(bundle_objects),
        sco_count=sco_count,
        non_sco_count=non_sco_count,
        uuid_version_counts=dict(sorted(version_counts.items())),
        invalid_format_count=invalid_format,
        invalid_uuid_version_count=invalid_version,
        duplicate_id_count=duplicate_ids,
        sco_namespace_misuse_count=sco_ns_misuse,
        cross_type_uuid_collision_count=cross_type_collisions,
        non_sco_v4_should_warning_count=should_v4_warnings,
        must_not_violation_count=must_not_total,
        should_warning_count=should_v4_warnings,
        must_not_pass=(must_not_total == 0),
        findings=tuple(findings),
    )


def build_default_scenarios() -> tuple[ScenarioSpec, ...]:
    """Return the bundled synthetic offline scenario suite for Issue #931."""
    return (
        ScenarioSpec(
            scenario_id="sc-01-opencti-reference-vectors",
            description=(
                "The 15 canonical pycti/OpenCTI reference vectors pinned in tests/test_stix_ids.py."
            ),
            objects=(
                IdSpec(label="malware-wellmess", stix_type="malware", name="  WellMess "),
                IdSpec(label="tool-mimikatz", stix_type="tool", name="Mimikatz"),
                IdSpec(label="campaign-opx", stix_type="campaign", name="Operation X"),
                IdSpec(label="intrusion-set-apt29", stix_type="intrusion-set", name="APT29"),
                IdSpec(label="infra-c2", stix_type="infrastructure", name="C2 cluster"),
                IdSpec(label="vuln-log4j", stix_type="vulnerability", name="CVE-2021-44228"),
                IdSpec(label="actor-sandworm", stix_type="threat-actor", name="Sandworm"),
                IdSpec(
                    label="ap-powershell",
                    stix_type="attack-pattern",
                    name="PowerShell",
                    mitre_id="T1059.001",
                ),
                IdSpec(
                    label="ap-gpo",
                    stix_type="attack-pattern",
                    name="Group Policy Modification",
                ),
                IdSpec(
                    label="coa-macros",
                    stix_type="course-of-action",
                    name="Disable macros",
                ),
                IdSpec(
                    label="identity-sector",
                    stix_type="identity",
                    name="Energy",
                    identity_class="class",
                ),
                IdSpec(
                    label="identity-system",
                    stix_type="identity",
                    name="CTIParsor",
                    identity_class="system",
                ),
                IdSpec(label="location-ua", stix_type="location", name="Ukraine"),
                IdSpec(
                    label="indicator-domain",
                    stix_type="indicator",
                    pattern="[domain-name:value = 'evil.example.com']",
                ),
                IdSpec(
                    label="marking-pap-green",
                    stix_type="marking-definition",
                    definition_type="PAP",
                    definition="PAP:GREEN",
                ),
            ),
        ),
        ScenarioSpec(
            scenario_id="sc-02-cross-type-name-collision",
            description=(
                "Objects of distinct STIX types sharing identical names "
                "(malware/tool, malware/campaign, infrastructure/vulnerability)."
            ),
            objects=(
                IdSpec(label="malware-cobalt-beacon", stix_type="malware", name="Cobalt Beacon"),
                IdSpec(label="tool-cobalt-beacon", stix_type="tool", name="Cobalt Beacon"),
                IdSpec(label="malware-stormwave", stix_type="malware", name="Stormwave"),
                IdSpec(label="campaign-stormwave", stix_type="campaign", name="Stormwave"),
                IdSpec(label="infra-sharedlab", stix_type="infrastructure", name="SharedLab"),
                IdSpec(label="vuln-sharedlab", stix_type="vulnerability", name="SharedLab"),
            ),
        ),
        ScenarioSpec(
            scenario_id="sc-03-capec-and-blank-mitre-id",
            description=(
                "CAPEC reference fallback to name, blank ATT&CK ID handling, and course-of-action IDs."
            ),
            objects=(
                IdSpec(
                    label="ap-capec-112",
                    stix_type="attack-pattern",
                    name="Brute Force",
                    mitre_id="CAPEC-112",
                ),
                IdSpec(
                    label="ap-blank-mitre",
                    stix_type="attack-pattern",
                    name="Credential Dumping",
                    mitre_id="   ",
                ),
                IdSpec(
                    label="coa-m1040",
                    stix_type="course-of-action",
                    name="Behavior Prevention on Endpoint",
                    mitre_id="M1040",
                ),
                IdSpec(
                    label="coa-blank-mitre",
                    stix_type="course-of-action",
                    name="Enable MFA",
                    mitre_id="\t",
                ),
            ),
        ),
        ScenarioSpec(
            scenario_id="sc-04-sco-and-js-trim-process",
            description=(
                "SCO process object alongside SDOs, checking JS trim semantics and SCO namespace rules."
            ),
            objects=(
                IdSpec(
                    label="process-cmd",
                    stix_type="process",
                    command_line="\ufeffcmd /c whoami\ufeff",
                ),
                IdSpec(
                    label="process-ctrl-char",
                    stix_type="process",
                    command_line="cmd /c whoami\x1c",
                ),
                IdSpec(
                    label="malware-loader",
                    stix_type="malware",
                    name="ExampleLoader",
                ),
                IdSpec(
                    label="indicator-ipv4",
                    stix_type="indicator",
                    pattern="[ipv4-addr:value = '192.0.2.10']",
                ),
            ),
        ),
        ScenarioSpec(
            scenario_id="sc-05-incident-and-normalization",
            description=(
                "Incident ID (ADR-0066 departure from pycti created timestamp) and case/space normalization."
            ),
            objects=(
                IdSpec(label="incident-q1", stix_type="incident", name="  Operation Test 2026  "),
                IdSpec(label="actor-example", stix_type="threat-actor", name="ExampleGroup"),
                IdSpec(label="location-fr", stix_type="location", name="France", location_type="Country"),
            ),
        ),
        ScenarioSpec(
            scenario_id="sc-06-adr0090-enrichment-preservation",
            description=(
                "ADR-0090 enrichment bundle mixing verbatim baseline IDs (UUIDv4 and legacy UUIDv5) "
                "with newly extracted objects."
            ),
            objects=(
                IdSpec(
                    label="baseline-malware-v4",
                    stix_type="malware",
                    name="BaselineMalware",
                    baseline_id="malware--11111111-1111-4111-8111-111111111111",
                ),
                IdSpec(
                    label="baseline-actor-v4",
                    stix_type="threat-actor",
                    name="BaselineActor",
                    baseline_id="threat-actor--22222222-2222-4222-8222-222222222222",
                ),
                IdSpec(
                    label="baseline-indicator-v5",
                    stix_type="indicator",
                    pattern="[domain-name:value = 'baseline.example.net']",
                    baseline_id="indicator--33333333-3333-5333-8333-333333333333",
                ),
                IdSpec(label="new-malware", stix_type="malware", name="NewDropper"),
                IdSpec(
                    label="new-indicator",
                    stix_type="indicator",
                    pattern="[domain-name:value = 'new.example.org']",
                ),
            ),
        ),
    )


def build_tradeoff_matrix() -> tuple[ProfileTradeoff, ...]:
    """Return the structured comparison matrix across the three STIX ID profiles."""
    return (
        ProfileTradeoff(
            profile="opencti",
            is_default=True,
            uuid_version_non_sco="5",
            namespace_non_sco=SCO_RESERVED_NAMESPACE,
            hashes_stix_type=False,
            consumer_compatibility=(
                "Exact match with OpenCTI/pycti standard IDs; eliminates foreign-ID aliases on import."
            ),
            determinism_across_reexports="High (identical IDs across independent re-exports).",
            diffability="High (stable IDs allow direct bundle-to-bundle diffs).",
            stix_2_9_must_not_compliant=False,
            stix_2_9_should_uuidv4=False,
            migration_cost="None (already shipped default since ADR-0066).",
            summary=(
                "Best for OpenCTI-first pipelines; knowingly departs from STIX 2.1 §2.9 MUST NOT "
                "rules (SCO namespace on SDOs and cross-type UUID reuse)."
            ),
        ),
        ProfileTradeoff(
            profile="portable_uuidv5",
            is_default=False,
            uuid_version_non_sco="5",
            namespace_non_sco=PORTABLE_NAMESPACE,
            hashes_stix_type=True,
            consumer_compatibility=(
                "Standard-compliant across strict STIX 2.1 validators on §2.9 MUST NOT; "
                "OpenCTI merges by properties and retains CTIParsor ID as an alias."
            ),
            determinism_across_reexports="High (identical IDs across independent re-exports).",
            diffability="High (stable IDs allow direct bundle-to-bundle diffs).",
            stix_2_9_must_not_compliant=True,
            stix_2_9_should_uuidv4=False,
            migration_cost=(
                "Moderate (requires selecting a permanent CTIParsor namespace UUID and "
                "one-time ID change for non-OpenCTI ID-keyed consumers)."
            ),
            summary=(
                "Best portable candidate for deterministic re-exports and clean diffs while "
                "fixing both §2.9 MUST NOT violations; keeps the validator {103} SHOULD warning."
            ),
        ),
        ProfileTradeoff(
            profile="portable_uuidv4",
            is_default=False,
            uuid_version_non_sco="4",
            namespace_non_sco="none (random)",
            hashes_stix_type=False,
            consumer_compatibility=(
                "Full STIX 2.1 §2.9 compliance (clears validator {103} warning); "
                "ID-keyed consumers (e.g. MISP) see new objects on every re-export without state."
            ),
            determinism_across_reexports="None without persistent ID storage across exports.",
            diffability="Low without persistent ID mapping table.",
            stix_2_9_must_not_compliant=True,
            stix_2_9_should_uuidv4=True,
            migration_cost=(
                "High if cross-export stability is required (needs persistent ID ledger per entity)."
            ),
            summary=(
                "Strictest §2.9 reading (clears {103} SHOULD warning), but breaks stateless "
                "re-export determinism and bundle diffing."
            ),
        ),
    )


def _parse_id_spec(raw: Any, index: int) -> IdSpec:
    """Parse and validate a single object specification from custom JSON input."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"Object spec at index {index} must be a JSON object")
    label = _require_str(raw, "label")
    stix_type = _require_str(raw, "stix_type")
    if not _STIX_TYPE_RE.fullmatch(stix_type):
        raise ValueError(f"Invalid STIX type {stix_type!r} in spec {label!r}")
    loc_type = _optional_str(raw, "location_type")
    spec = IdSpec(
        label=label,
        stix_type=stix_type,
        name=_optional_str(raw, "name"),
        mitre_id=_optional_str(raw, "mitre_id"),
        identity_class=_optional_str(raw, "identity_class"),
        location_type=loc_type if loc_type is not None else "Country",
        pattern=_optional_str(raw, "pattern"),
        command_line=_optional_str(raw, "command_line"),
        definition_type=_optional_str(raw, "definition_type"),
        definition=_optional_str(raw, "definition"),
        baseline_id=_optional_str(raw, "baseline_id"),
    )
    if spec.baseline_id is None:
        # Validate that required OpenCTI fields exist for non-baseline specs.
        opencti_payload_for_spec(spec)
    return spec


def _parse_custom_payload(
    payload: Any,
) -> tuple[str, tuple[ScenarioSpec, ...] | None, list[Mapping[str, Any]] | None]:
    """Parse custom JSON input as either evaluation scenarios or a raw STIX 2.1 bundle."""
    if not isinstance(payload, Mapping):
        raise ValueError("Custom input JSON must be an object")

    if payload.get("type") == "bundle" and isinstance(payload.get("objects"), list):
        objects: list[Mapping[str, Any]] = []
        for idx, entry in enumerate(payload["objects"]):
            if not isinstance(entry, Mapping):
                raise ValueError(f"Bundle object at index {idx} must be a JSON object")
            objects.append(entry)
        return "custom_bundle_input", None, objects

    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError(
            "Custom input JSON must contain either a STIX bundle ('type': 'bundle', 'objects': [...]) "
            "or a non-empty 'scenarios' list."
        )

    scenarios: list[ScenarioSpec] = []
    seen_ids: set[str] = set()
    for s_idx, raw_sc in enumerate(raw_scenarios):
        if not isinstance(raw_sc, Mapping):
            raise ValueError(f"Scenario at index {s_idx} must be a JSON object")
        scenario_id = _require_str(raw_sc, "scenario_id")
        if scenario_id in seen_ids:
            raise ValueError(f"Duplicate scenario_id {scenario_id!r}")
        seen_ids.add(scenario_id)
        description = _optional_str(raw_sc, "description") or scenario_id
        raw_objects = raw_sc.get("objects")
        if not isinstance(raw_objects, list) or not raw_objects:
            raise ValueError(f"Scenario {scenario_id!r} must have a non-empty 'objects' list")
        parsed_objs = tuple(_parse_id_spec(item, o_idx) for o_idx, item in enumerate(raw_objects))
        scenarios.append(ScenarioSpec(scenario_id=scenario_id, description=description, objects=parsed_objs))
    return "custom_scenarios_input", tuple(scenarios), None


def _evaluate_profile(
    profile: str,
    scenarios: Sequence[ScenarioSpec],
    *,
    seed: int,
) -> ProfileEvaluation:
    """Evaluate one STIX ID profile across all scenarios."""
    scenario_results: list[ScenarioProfileResult] = []

    total_objects = 0
    sco_objects = 0
    non_sco_objects = 0
    total_must_not = 0
    total_sco_ns = 0
    total_cross_type = 0
    total_invalid_fmt = 0
    total_invalid_ver = 0
    total_dups = 0
    total_should = 0
    det_identical = 0
    det_total = 0
    enr_preserved = 0
    enr_total = 0

    for sc_index, scenario in enumerate(scenarios):
        # Independent PRNG seeds per export simulate two stateless re-exports for UUIDv4.
        rng_export_1 = random.Random(seed + sc_index * 1009)  # noqa: S311
        rng_export_2 = random.Random(seed + sc_index * 1009 + 500_009)  # noqa: S311

        records_1 = tuple(
            generate_object_id(spec, profile, rng=rng_export_1) for spec in scenario.objects
        )
        records_2 = tuple(
            generate_object_id(spec, profile, rng=rng_export_2) for spec in scenario.objects
        )

        bundle_objs = [_spec_to_bundle_object(spec, rec) for spec, rec in zip(scenario.objects, records_1, strict=True)]
        provenance = {rec.stix_id: rec.namespace_used for rec in records_1 if not rec.preserved_from_baseline}
        verification = verify_bundle_stix_2_9(
            bundle_objs,
            namespace_provenance=provenance,
            probe_sco_namespace=True,
        )

        identical = sum(
            1 for r1, r2 in zip(records_1, records_2, strict=True) if r1.stix_id == r2.stix_id
        )
        changed = len(records_1) - identical
        det_rate = round(identical / len(records_1), 4) if records_1 else 1.0
        determinism = DeterminismCheckResult(
            export_1_count=len(records_1),
            export_2_count=len(records_2),
            identical_id_count=identical,
            changed_id_count=changed,
            preservation_rate=det_rate,
            deterministic=(changed == 0),
        )

        baseline_pairs = [
            (spec, rec)
            for spec, rec in zip(scenario.objects, records_1, strict=True)
            if spec.baseline_id is not None
        ]
        preserved = sum(1 for spec, rec in baseline_pairs if rec.stix_id == spec.baseline_id)
        mutated = len(baseline_pairs) - preserved
        enr_rate = round(preserved / len(baseline_pairs), 4) if baseline_pairs else 1.0
        enrichment = EnrichmentCheckResult(
            baseline_object_count=len(baseline_pairs),
            preserved_verbatim_count=preserved,
            mutated_or_dropped_count=mutated,
            preservation_rate=enr_rate,
            adr_0090_preserved=(mutated == 0),
        )

        scenario_results.append(
            ScenarioProfileResult(
                scenario_id=scenario.scenario_id,
                description=scenario.description,
                verification=verification,
                determinism=determinism,
                enrichment=enrichment,
                generated_ids=records_1,
            )
        )

        total_objects += verification.object_count
        sco_objects += verification.sco_count
        non_sco_objects += verification.non_sco_count
        total_must_not += verification.must_not_violation_count
        total_sco_ns += verification.sco_namespace_misuse_count
        total_cross_type += verification.cross_type_uuid_collision_count
        total_invalid_fmt += verification.invalid_format_count
        total_invalid_ver += verification.invalid_uuid_version_count
        total_dups += verification.duplicate_id_count
        total_should += verification.should_warning_count
        det_identical += identical
        det_total += len(records_1)
        enr_preserved += preserved
        enr_total += len(baseline_pairs)

    return ProfileEvaluation(
        profile=profile,
        total_objects=total_objects,
        sco_objects=sco_objects,
        non_sco_objects=non_sco_objects,
        total_must_not_violations=total_must_not,
        total_sco_namespace_misuse=total_sco_ns,
        total_cross_type_collisions=total_cross_type,
        total_invalid_format=total_invalid_fmt,
        total_invalid_uuid_version=total_invalid_ver,
        total_duplicate_ids=total_dups,
        total_should_warnings=total_should,
        overall_must_not_pass=(total_must_not == 0),
        determinism_identical_count=det_identical,
        determinism_total_count=det_total,
        determinism_rate=round(det_identical / det_total, 4) if det_total else 1.0,
        enrichment_preserved_count=enr_preserved,
        enrichment_total_count=enr_total,
        enrichment_preservation_rate=round(enr_preserved / enr_total, 4) if enr_total else 1.0,
        scenarios=tuple(scenario_results),
    )


def evaluate_portable_stix_id_profiles(
    input_path: str | Path | None = None,
    *,
    seed: int = DEFAULT_SEED,
    stix_ids_path: Path | None = None,
    stage4_path: Path | None = None,
) -> PortableStixIdProfileReport:
    """Run the full offline STIX 2.1 §2.9 ID profile evaluation suite."""
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an integer")

    source = DEFAULT_SOURCE
    scenarios: tuple[ScenarioSpec, ...] = build_default_scenarios()
    arbitrary_check: BundleVerificationResult | None = None

    if input_path is not None:
        raw_text = Path(input_path).read_text(encoding="utf-8")
        payload = json.loads(raw_text)
        source, custom_scenarios, raw_bundle_objects = _parse_custom_payload(payload)
        if custom_scenarios is not None:
            scenarios = custom_scenarios
        if raw_bundle_objects is not None:
            arbitrary_check = verify_bundle_stix_2_9(raw_bundle_objects, probe_sco_namespace=True)

    inspection = inspect_shipped_stix_ids(stix_ids_path=stix_ids_path, stage4_path=stage4_path)
    profiles = {
        name: _evaluate_profile(name, scenarios, seed=seed)
        for name in PROFILES
    }

    return PortableStixIdProfileReport(
        schema_version=EVAL_SCHEMA_VERSION,
        suite_id=DEFAULT_SUITE_ID if source == DEFAULT_SOURCE else source,
        source=source,
        seed=seed,
        real_llm_executed=False,
        portable_namespace_candidate=PORTABLE_NAMESPACE,
        sco_reserved_namespace=SCO_RESERVED_NAMESPACE,
        non_goals=NON_GOALS,
        shipped_inspection=inspection,
        profiles=profiles,
        tradeoff_matrix=build_tradeoff_matrix(),
        arbitrary_bundle_check=arbitrary_check,
    )


def render_markdown_report(report: PortableStixIdProfileReport) -> str:
    """Render an evaluation report as structured Markdown tables."""
    insp = report.shipped_inspection
    lines = [
        "# Portable STIX 2.1 §2.9 ID Profile Evaluation (#931)",
        "",
        f"- Schema: `{report.schema_version}`",
        f"- Suite: `{report.suite_id}`",
        f"- Source: `{report.source}`",
        f"- Seed: `{report.seed}`",
        f"- Real LLM executed: `{report.real_llm_executed}`",
        f"- SCO-reserved namespace (§2.9): `{report.sco_reserved_namespace}`",
        f"- Candidate portable namespace: `{report.portable_namespace_candidate}`",
        "",
        "## Shipped `pipeline/stix_ids.py` inspection",
        "",
        f"- File: `{insp.stix_ids_path}`",
        f"- `OASIS_NAMESPACE`: `{insp.oasis_namespace}`",
        f"- Uses SCO-reserved namespace: `{insp.uses_sco_reserved_namespace}`",
        f"- `_BY_NAME` types: `{', '.join(insp.by_name_types)}`",
        f"- `_gen` hashes `stix_type`: `{insp.gen_hashes_stix_type}`",
        f"- `incident_id` departs from OpenCTI: `{insp.incident_departs_from_opencti}`",
        f"- Stage 4 `stix_ids.*` call sites: `{insp.stage4_call_site_count}`",
        "",
        "## Profile comparison summary",
        "",
        (
            "| Profile | Objects | SCO NS misuse | Cross-type collisions | Invalid fmt/ver/dup | "
            "MUST NOT pass | SHOULD {103} warnings | Determinism | ADR-0090 preserved |"
        ),
        "| --- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |",
    ]

    for name in PROFILES:
        ev = report.profiles[name]
        other_err = ev.total_invalid_format + ev.total_invalid_uuid_version + ev.total_duplicate_ids
        lines.append(
            f"| `{ev.profile}` | {ev.total_objects} | {ev.total_sco_namespace_misuse} | "
            f"{ev.total_cross_type_collisions} | {other_err} | "
            f"{'PASS' if ev.overall_must_not_pass else 'FAIL'} | {ev.total_should_warnings} | "
            f"{ev.determinism_identical_count}/{ev.determinism_total_count} ({ev.determinism_rate:.4f}) | "
            f"{ev.enrichment_preserved_count}/{ev.enrichment_total_count} ({ev.enrichment_preservation_rate:.4f}) |"
        )

    lines.extend(
        [
            "",
            "## Trade-off matrix",
            "",
            (
                "| Profile | Default | Non-SCO UUIDv | Hashes type | §2.9 MUST NOT | §2.9 SHOULD v4 | "
                "Consumer compatibility | Determinism | Diffability | Migration cost |"
            ),
            "| --- | :---: | :---: | :---: | :---: | :---: | --- | --- | --- | --- |",
        ]
    )
    for row in report.tradeoff_matrix:
        lines.append(
            f"| `{row.profile}` | {'Yes' if row.is_default else 'No'} | "
            f"`{row.uuid_version_non_sco}` | {'Yes' if row.hashes_stix_type else 'No'} | "
            f"{'PASS' if row.stix_2_9_must_not_compliant else 'FAIL'} | "
            f"{'Yes' if row.stix_2_9_should_uuidv4 else 'No'} | "
            f"{row.consumer_compatibility} | {row.determinism_across_reexports} | "
            f"{row.diffability} | {row.migration_cost} |"
        )

    if report.arbitrary_bundle_check is not None:
        ab = report.arbitrary_bundle_check
        lines.extend(
            [
                "",
                "## Custom STIX bundle verification",
                "",
                f"- Objects: `{ab.object_count}` (SCO: `{ab.sco_count}`, non-SCO: `{ab.non_sco_count}`)",
                f"- MUST NOT pass: `{ab.must_not_pass}` (violations: `{ab.must_not_violation_count}`)",
                f"- SCO namespace misuse: `{ab.sco_namespace_misuse_count}`",
                f"- Cross-type UUID collisions: `{ab.cross_type_uuid_collision_count}`",
                f"- Invalid format: `{ab.invalid_format_count}`",
                f"- Invalid UUID version: `{ab.invalid_uuid_version_count}`",
                f"- Duplicate IDs: `{ab.duplicate_id_count}`",
                f"- Non-SCO UUIDv5 warnings ({{103}}): `{ab.non_sco_v4_should_warning_count}`",
            ]
        )

    lines.extend(["", "## Non-goals", ""])
    for item in report.non_goals:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
