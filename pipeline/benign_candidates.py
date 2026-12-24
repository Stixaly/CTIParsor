"""Reviewed candidate evaluation for legitimate observables (#674, ADR-0095).

Turns analyst refusal logs into *reviewed, versioned enrichment proposals*
without mutating ``pipeline/data/legitimate_observables.json`` or changing the
pipeline's default filtering behaviour.  A single analyst refusal is never
treated as proof of global benignity: candidates must carry complete
provenance, agree on ``legitimate_artifact`` across at least
``min_distinct_reports`` distinct reports, resolve to a standard directory (or
normalised registry key), avoid every ``never_listed`` entry, and pass an
in-memory non-regression check.  ``auto_apply_allowed`` is always ``False``.
"""
from __future__ import annotations

import copy
import difflib
import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pipeline.benign import _LEGIT_PATH, registry_path

PROPOSAL_SCHEMA_VERSION = "legitimate-observables-proposal/1"
VALID_DISPOSITIONS = (
    "legitimate_artifact",
    "documentation_example",
    "malicious_abuse_of_legitimate_tool",
    "unknown",
)
SUPPORTED_ENTITY_TYPES = ("file", "registry_key")

_DRIVE = re.compile(r"^[a-z]:\\")
_ATTACK_CUE_RE = re.compile(
    r"(?:"
    r"credential\s+dumping|dump\s+lsass|lsass\s+dump|masquerad|payload\s+drop|"
    r"dll\s+hijack|persistence\s+subkey|stolen\s+hive|exfiltrat|c2\s+beacon|"
    r"malicious\s+execution|reverse\s+shell"
    r")",
    re.IGNORECASE,
)
_PLACEHOLDER_CUE_RE = re.compile(
    r"(?:"
    r"<user>|<username>|\bexample\.exe\b|\bsample\.dll\b|\bfoo\.exe\b|\bbar\.dll\b|"
    r"\btest\.exe\b|\bplaceholder\b"
    r")",
    re.IGNORECASE,
)
_SUSPICIOUS_WINDOWS_DIR_MARKERS = (
    "\\users\\public\\",
    "\\users\\public",
    "\\temp\\",
    "%temp%",
    "%appdata%",
)
_SUSPICIOUS_UNIX_DIR_MARKERS = (
    "/tmp/",  # noqa: S108 — literal directory pattern for rejection guard, never opened
    "/var/tmp/",  # noqa: S108 — literal directory pattern for rejection guard, never opened
    "/dev/shm/",  # noqa: S108 — literal directory pattern for rejection guard, never opened
)
_SUSPICIOUS_UNIX_EXACT_DIRS = frozenset({
    "/tmp",  # noqa: S108 — literal directory pattern for rejection guard, never opened
    "/var/tmp",  # noqa: S108 — literal directory pattern for rejection guard, never opened
    "/dev/shm",  # noqa: S108 — literal directory pattern for rejection guard, never opened
})


@dataclass(frozen=True)
class CorpusProvenance:
    """Provenance metadata describing the corpus used to build a proposal."""

    corpus_id: str
    corpus_version: str
    source_description: str
    generated_at: str
    reviewer_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize corpus provenance metadata to a JSON-compatible dictionary."""
        return {
            "corpus_id": self.corpus_id,
            "corpus_version": self.corpus_version,
            "source_description": self.source_description,
            "generated_at": self.generated_at,
            "reviewer_required": self.reviewer_required,
        }


@dataclass(frozen=True)
class RejectionObservation:
    """One analyst refusal observation extracted from a triage or review log."""

    entity_type: str
    value: str
    report_id: str
    context_excerpt: str
    analyst_reason: str
    source: str
    disposition: str = "unknown"
    has_hash: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this refusal observation to a JSON-compatible dictionary."""
        return {
            "entity_type": self.entity_type,
            "value": self.value,
            "report_id": self.report_id,
            "context_excerpt": self.context_excerpt,
            "analyst_reason": self.analyst_reason,
            "source": self.source,
            "disposition": self.disposition,
            "has_hash": self.has_hash,
        }


@dataclass(frozen=True)
class CandidateDecision:
    """Deterministic review outcome for one canonical candidate observable."""

    status: str
    category: str
    normalized_value: str
    target_dir: str | None
    classification: str
    reasons: tuple[str, ...]
    rejection_codes: tuple[str, ...]
    evidence_count: int
    distinct_reports: tuple[str, ...]
    observations: tuple[RejectionObservation, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this candidate decision to a JSON-compatible dictionary."""
        return {
            "status": self.status,
            "category": self.category,
            "normalized_value": self.normalized_value,
            "target_dir": self.target_dir,
            "classification": self.classification,
            "reasons": list(self.reasons),
            "rejection_codes": list(self.rejection_codes),
            "evidence_count": self.evidence_count,
            "distinct_reports": list(self.distinct_reports),
            "observations": [obs.to_dict() for obs in self.observations],
        }


@dataclass(frozen=True)
class NonRegressionReport:
    """Result of checking a proposed list against invariants and test cases."""

    passed: bool
    never_listed_ok: bool
    unique_entries_ok: bool
    sorted_registry_keys_ok: bool
    positive_regressions: tuple[str, ...]
    negative_regressions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the non-regression report to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "never_listed_ok": self.never_listed_ok,
            "unique_entries_ok": self.unique_entries_ok,
            "sorted_registry_keys_ok": self.sorted_registry_keys_ok,
            "positive_regressions": list(self.positive_regressions),
            "negative_regressions": list(self.negative_regressions),
        }


@dataclass(frozen=True)
class EnrichmentProposal:
    """Review-only enrichment proposal with an in-memory patch and unified diff."""

    schema_version: str
    base_list_version: str
    base_list_sha256: str
    proposed_version: str
    corpus_provenance: CorpusProvenance
    auto_apply_allowed: bool
    candidates: tuple[CandidateDecision, ...]
    rejected_candidates: tuple[CandidateDecision, ...]
    already_listed: tuple[CandidateDecision, ...]
    proposed_list: dict[str, Any]
    unified_diff: str
    summary: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete enrichment proposal to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "base_list_version": self.base_list_version,
            "base_list_sha256": self.base_list_sha256,
            "proposed_version": self.proposed_version,
            "corpus_provenance": self.corpus_provenance.to_dict(),
            "auto_apply_allowed": self.auto_apply_allowed,
            "candidates": [c.to_dict() for c in self.candidates],
            "rejected_candidates": [c.to_dict() for c in self.rejected_candidates],
            "already_listed": [c.to_dict() for c in self.already_listed],
            "proposed_list": self.proposed_list,
            "unified_diff": self.unified_diff,
            "summary": dict(self.summary),
        }


def _load_base_list(base_path: Path | None = None) -> tuple[dict[str, Any], str]:
    path = _LEGIT_PATH if base_path is None else Path(base_path)
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    sha256 = hashlib.sha256(raw).hexdigest()
    return data, sha256


def _by_name(groups: list[dict[str, Any]]) -> dict[str, frozenset[str]]:
    out: dict[str, set[str]] = {}
    for group in groups:
        dirs = {str(d).lower() for d in group.get("dirs", [])}
        for name in group.get("names", []):
            out.setdefault(str(name).lower(), set()).update(dirs)
    return {name: frozenset(dirs) for name, dirs in out.items()}


def _sorted_windows_roots(data: dict[str, Any]) -> tuple[str, ...]:
    return tuple(sorted((str(r).lower() for r in data.get("windows_roots", [])), key=len, reverse=True))


def _windows_dir_for_roots(directory: str, roots: tuple[str, ...]) -> str | None:
    d = directory.lower()
    if d.startswith("\\??\\"):
        d = d[4:]
    if _DRIVE.match(d):
        d = "c" + d[1:]
    for root in roots:
        if d == root:
            return ""
        if d.startswith(root + "\\"):
            return d[len(root) + 1:]
    return None if _DRIVE.match(d) or d.startswith("\\") or d.startswith("%") else d


def _match_unix_dir_pattern(directory: str, patterns: Iterable[str]) -> str | None:
    d = directory.rstrip("/") or "/"
    if d == "$home":
        d = "~"
    got = d.split("/")
    for pattern in sorted(patterns):
        want = pattern.split("/")
        if len(want) == len(got) and all(
            w == g or (w == "*" and g) for w, g in zip(want, got, strict=True)
        ):
            return pattern
    return None


def _never_listed_sets(base_data: dict[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    never = base_data.get("never_listed", {})
    never_keys = frozenset(registry_path(str(k)) for k in never.get("windows_registry_keys", []))
    never_files = frozenset(str(f).lower() for f in never.get("files", []))
    return never_keys, never_files


def _standard_dirs(base_data: dict[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    win_dirs = frozenset(
        str(d).lower()
        for group in base_data.get("windows_files", [])
        for d in group.get("dirs", [])
    )
    unix_dirs = frozenset(
        str(d).lower()
        for group in base_data.get("unix_files", [])
        for d in group.get("dirs", [])
    )
    return win_dirs, unix_dirs


def _extract_basename(value: str) -> str:
    cleaned = value.strip().strip("\"'").lower().replace("/", "\\")
    return cleaned.rpartition("\\")[2]


def _is_suspicious_windows_dir(directory: str) -> bool:
    d = directory.lower()
    if d.startswith("\\\\") and not d.startswith(("\\\\.\\", "\\\\?\\")):
        return True
    padded = d + "\\"
    return any(marker in padded for marker in _SUSPICIOUS_WINDOWS_DIR_MARKERS)


def _is_suspicious_unix_dir(directory: str) -> bool:
    d = (directory.rstrip("/") or "/").lower()
    if d in _SUSPICIOUS_UNIX_EXACT_DIRS:
        return True
    padded = d + "/"
    return any(marker in padded for marker in _SUSPICIOUS_UNIX_DIR_MARKERS)


def _canonicalize_observation(
    obs: RejectionObservation,
    roots: tuple[str, ...],
    std_win_dirs: frozenset[str],
    std_unix_dirs: frozenset[str],
) -> tuple[str, str, str | None, str | None]:
    """Return (category, normalized_value, target_dir, path_error_code)."""
    etype = obs.entity_type.strip().lower()
    raw = obs.value.strip().strip("\"'")
    if etype not in SUPPORTED_ENTITY_TYPES:
        return (f"unsupported:{etype or 'unknown'}", raw.lower(), None, "unsupported_entity_type")
    if not raw:
        return (etype, "", None, "ambiguous_candidate")
    if etype == "registry_key":
        norm = registry_path(raw)
        if not norm:
            return ("registry_key", "", None, "ambiguous_candidate")
        return ("registry_key", norm, None, None)

    low = raw.lower()
    win_candidate = low.replace("/", "\\")
    if "\\" in raw or bool(_DRIVE.match(win_candidate)):
        directory, _, name = win_candidate.rpartition("\\")
        if not name:
            return ("windows_file", win_candidate, directory or None, "ambiguous_candidate")
        if directory.startswith("\\\\") and not directory.startswith(("\\\\.\\", "\\\\?\\")):
            return ("windows_file", name, directory, "non_standard_directory")
        if _is_suspicious_windows_dir(directory):
            return ("windows_file", name, directory, "non_standard_directory")
        rel = _windows_dir_for_roots(directory, roots)
        if rel is None or rel not in std_win_dirs:
            return ("windows_file", name, rel if rel is not None else directory, "non_standard_directory")
        return ("windows_file", name, rel, None)

    if "/" in raw:
        directory, _, name = low.rpartition("/")
        norm_dir = directory.rstrip("/") or "/"
        if not name:
            return ("unix_file", low, norm_dir, "ambiguous_candidate")
        if _is_suspicious_unix_dir(norm_dir):
            return ("unix_file", name, norm_dir, "non_standard_directory")
        matched = _match_unix_dir_pattern(norm_dir, std_unix_dirs)
        if matched is None:
            return ("unix_file", name, norm_dir, "non_standard_directory")
        return ("unix_file", name, matched, None)

    return ("file", low, None, "missing_standard_directory")


def _add_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _is_already_listed(
    base_data: dict[str, Any],
    category: str,
    normalized_value: str,
    target_dir: str | None,
) -> bool:
    if category == "windows_file" and target_dir is not None:
        win_map = _by_name(base_data.get("windows_files", []))
        return target_dir in win_map.get(normalized_value, frozenset())
    if category == "unix_file" and target_dir is not None:
        unix_map = _by_name(base_data.get("unix_files", []))
        return target_dir in unix_map.get(normalized_value, frozenset())
    if category == "registry_key":
        reg_keys = {registry_path(str(k)) for k in base_data.get("windows_registry_keys", [])}
        return normalized_value in reg_keys
    return False


def _format_list_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _insert_file_entry(groups: list[dict[str, Any]], name: str, target_dir: str) -> None:
    for group in groups:
        dirs = {str(d).lower() for d in group.get("dirs", [])}
        if target_dir in dirs and name in {str(n).lower() for n in group.get("names", [])}:
            return
    for group in groups:
        dirs = {str(d).lower() for d in group.get("dirs", [])}
        if dirs == {target_dir}:
            names = sorted({str(n).lower() for n in group.get("names", [])} | {name})
            group["names"] = names
            return
    groups.append({"dirs": [target_dir], "names": [name]})


def _build_proposed_list(
    base_data: dict[str, Any],
    proposed_version: str,
    proposed_candidates: Sequence[CandidateDecision],
) -> dict[str, Any]:
    proposed = copy.deepcopy(base_data)
    proposed["version"] = proposed_version

    win_groups: list[dict[str, Any]] = proposed.setdefault("windows_files", [])
    unix_groups: list[dict[str, Any]] = proposed.setdefault("unix_files", [])
    reg_keys = {registry_path(str(k)) for k in proposed.get("windows_registry_keys", [])}

    for cand in proposed_candidates:
        if cand.category == "windows_file" and cand.target_dir is not None:
            _insert_file_entry(win_groups, cand.normalized_value, cand.target_dir)
        elif cand.category == "unix_file" and cand.target_dir is not None:
            _insert_file_entry(unix_groups, cand.normalized_value, cand.target_dir)
        elif cand.category == "registry_key":
            reg_keys.add(registry_path(cand.normalized_value))

    proposed["windows_registry_keys"] = sorted(k for k in reg_keys if k)
    return proposed


def evaluate_candidates(
    observations: Sequence[RejectionObservation],
    *,
    base_list_path: Path | None = None,
    min_distinct_reports: int = 2,
) -> tuple[list[CandidateDecision], list[CandidateDecision], list[CandidateDecision]]:
    """Evaluate refusal observations into (proposed, rejected, already_listed) decisions."""
    if min_distinct_reports < 1:
        raise ValueError("min_distinct_reports must be at least 1")

    base_data, _ = _load_base_list(base_list_path)
    roots = _sorted_windows_roots(base_data)
    std_win_dirs, std_unix_dirs = _standard_dirs(base_data)
    never_keys, never_files = _never_listed_sets(base_data)

    grouped: dict[tuple[str, str, str | None], list[RejectionObservation]] = {}
    for obs in observations:
        category, norm_val, target_dir, _ = _canonicalize_observation(
            obs, roots, std_win_dirs, std_unix_dirs
        )
        grouped.setdefault((category, norm_val, target_dir), []).append(obs)

    proposed: list[CandidateDecision] = []
    rejected: list[CandidateDecision] = []
    already_listed: list[CandidateDecision] = []

    for (category, norm_val, target_dir), group_obs in sorted(
        grouped.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or "")
    ):
        codes: list[str] = []
        reasons: list[str] = []
        dispositions: set[str] = set()
        reports: set[str] = set()
        for obs in group_obs:
            _, _, _, path_err = _canonicalize_observation(obs, roots, std_win_dirs, std_unix_dirs)
            etype = obs.entity_type.strip().lower()
            disp = obs.disposition.strip().lower()
            dispositions.add(disp)

            report_id = obs.report_id.strip()
            if report_id:
                reports.add(report_id)

            # 1. Strict never_listed guard (highest priority).
            if etype == "registry_key" and registry_path(obs.value) in never_keys:
                _add_unique(codes, "never_listed_protected")
                _add_unique(reasons, "Protected registry hive listed under never_listed.")
            elif etype == "file" and _extract_basename(obs.value) in never_files:
                _add_unique(codes, "never_listed_protected")
                _add_unique(reasons, "Protected filename listed under never_listed.")

            # 2. Entity type and hash guards.
            if etype not in SUPPORTED_ENTITY_TYPES:
                _add_unique(codes, "unsupported_entity_type")
                _add_unique(reasons, f"Entity type '{etype or 'unknown'}' is not eligible for enrichment.")
            if obs.has_hash:
                _add_unique(codes, "hashed_file_forbidden")
                _add_unique(reasons, "Files carrying cryptographic hashes must remain indicators.")

            # 3. Context, reason, and source completeness.
            if not obs.context_excerpt.strip() or not obs.analyst_reason.strip() or not obs.source.strip():
                _add_unique(codes, "missing_provenance_or_context")
                _add_unique(reasons, "Observation is missing context_excerpt, analyst_reason, or source.")

            # 4. Path/directory standardness.
            if path_err is not None and path_err not in ("unsupported_entity_type",):
                _add_unique(codes, path_err)
                if path_err == "non_standard_directory":
                    _add_unique(reasons, "Observable path is outside the standard system directory allowlist.")
                elif path_err == "missing_standard_directory":
                    _add_unique(reasons, "Bare filename lacks explicit standard directory context.")
                else:
                    _add_unique(reasons, "Observable value could not be normalised unambiguously.")

            # 5. Attack / malicious abuse cues.
            combined_text = f"{obs.context_excerpt}\n{obs.analyst_reason}"
            if disp == "malicious_abuse_of_legitimate_tool" or _ATTACK_CUE_RE.search(combined_text):
                _add_unique(codes, "attack_context_detected")
                _add_unique(reasons, "Context or disposition indicates malicious abuse of a legitimate tool.")

            # 6. Documentation / placeholder examples.
            placeholder_text = f"{obs.value}\n{obs.context_excerpt}\n{obs.analyst_reason}"
            if disp == "documentation_example" or _PLACEHOLDER_CUE_RE.search(placeholder_text):
                _add_unique(codes, "documentation_example_not_global")
                _add_unique(reasons, "Documentation or placeholder example is not a global legitimate observable.")

            # 7. Disposition validity / ambiguity.
            if disp not in VALID_DISPOSITIONS or disp == "unknown":
                _add_unique(codes, "ambiguous_candidate")
                _add_unique(reasons, f"Disposition '{disp or 'empty'}' is ambiguous or unsupported.")

        # 8. Conflicting dispositions across observations of the same candidate.
        if len(dispositions) > 1:
            _add_unique(codes, "conflicting_dispositions")
            _add_unique(reasons, "Multiple observations disagree on the candidate's disposition.")

        if "never_listed_protected" in codes:
            classification = "never_listed"
        elif "malicious_abuse_of_legitimate_tool" in dispositions or "attack_context_detected" in codes:
            classification = "malicious_abuse_of_legitimate_tool"
        elif "conflicting_dispositions" in codes:
            classification = "unknown"
        elif "documentation_example" in dispositions or "documentation_example_not_global" in codes:
            classification = "documentation_example"
        elif dispositions == {"legitimate_artifact"}:
            classification = "legitimate_artifact"
        else:
            classification = "unknown"

        distinct_reports = tuple(sorted(reports))
        if not codes and _is_already_listed(base_data, category, norm_val, target_dir):
            already_listed.append(
                CandidateDecision(
                    status="already_listed",
                    category=category,
                    normalized_value=norm_val,
                    target_dir=target_dir,
                    classification=classification,
                    reasons=("Already present in the base legitimate observables list.",),
                    rejection_codes=(),
                    evidence_count=len(group_obs),
                    distinct_reports=distinct_reports,
                    observations=tuple(group_obs),
                )
            )
            continue

        if not codes and len(distinct_reports) < min_distinct_reports:
            _add_unique(codes, "insufficient_report_support")
            _add_unique(
                reasons,
                f"Requires at least {min_distinct_reports} distinct reports "
                f"(found {len(distinct_reports)}).",
            )

        if codes:
            rejected.append(
                CandidateDecision(
                    status="rejected",
                    category=category,
                    normalized_value=norm_val,
                    target_dir=target_dir,
                    classification=classification,
                    reasons=tuple(reasons),
                    rejection_codes=tuple(codes),
                    evidence_count=len(group_obs),
                    distinct_reports=distinct_reports,
                    observations=tuple(group_obs),
                )
            )
        else:
            proposed.append(
                CandidateDecision(
                    status="proposed",
                    category=category,
                    normalized_value=norm_val,
                    target_dir=target_dir,
                    classification=classification,
                    reasons=(
                        f"Supported as legitimate_artifact across {len(distinct_reports)} distinct reports.",
                    ),
                    rejection_codes=(),
                    evidence_count=len(group_obs),
                    distinct_reports=distinct_reports,
                    observations=tuple(group_obs),
                )
            )

    return proposed, rejected, already_listed


def generate_enrichment_proposal(
    observations: Sequence[RejectionObservation],
    corpus_provenance: CorpusProvenance,
    *,
    base_list_path: Path | None = None,
    proposed_version: str | None = None,
    min_distinct_reports: int = 2,
) -> EnrichmentProposal:
    """Build a review-only, versioned enrichment proposal and unified diff."""
    base_data, base_sha256 = _load_base_list(base_list_path)
    base_version = str(base_data.get("version", "unknown"))
    target_version = proposed_version or datetime.now(timezone.utc).strftime("%Y-%m-%d")

    proposed_candidates, rejected_candidates, already_listed = evaluate_candidates(
        observations,
        base_list_path=base_list_path,
        min_distinct_reports=min_distinct_reports,
    )
    proposed_list = _build_proposed_list(base_data, target_version, proposed_candidates)

    base_text = _format_list_json(base_data)
    proposed_text = _format_list_json(proposed_list)
    unified_diff = "".join(
        difflib.unified_diff(
            base_text.splitlines(keepends=True),
            proposed_text.splitlines(keepends=True),
            fromfile=f"legitimate_observables.json@{base_version}",
            tofile=f"legitimate_observables.json@{target_version}",
        )
    )

    summary = {
        "total_observations": len(observations),
        "proposed_count": len(proposed_candidates),
        "rejected_count": len(rejected_candidates),
        "already_listed_count": len(already_listed),
        "proposed_windows_files": sum(1 for c in proposed_candidates if c.category == "windows_file"),
        "proposed_unix_files": sum(1 for c in proposed_candidates if c.category == "unix_file"),
        "proposed_registry_keys": sum(1 for c in proposed_candidates if c.category == "registry_key"),
    }

    return EnrichmentProposal(
        schema_version=PROPOSAL_SCHEMA_VERSION,
        base_list_version=base_version,
        base_list_sha256=base_sha256,
        proposed_version=target_version,
        corpus_provenance=corpus_provenance,
        auto_apply_allowed=False,
        candidates=tuple(proposed_candidates),
        rejected_candidates=tuple(rejected_candidates),
        already_listed=tuple(already_listed),
        proposed_list=proposed_list,
        unified_diff=unified_diff,
        summary=summary,
    )


def _match_legitimate_in_memory(proposed_list: dict[str, Any], entity_type: str, value: str) -> str | None:
    """In-memory equivalent of pipeline.benign matching without touching caches."""
    etype = entity_type.strip().lower()
    v = value.strip().lower()
    if not v:
        return None
    roots = _sorted_windows_roots(proposed_list)
    win_files = _by_name(proposed_list.get("windows_files", []))
    unix_files = _by_name(proposed_list.get("unix_files", []))
    reg_keys = frozenset(registry_path(str(k)) for k in proposed_list.get("windows_registry_keys", []))

    if etype == "registry_key":
        key = registry_path(v)
        return "legitimate_registry_key" if key and key in reg_keys else None

    if etype == "file":
        v = v.strip("\"'")
        win_candidate = v.replace("/", "\\")
        if "\\" in v or bool(_DRIVE.match(win_candidate)):
            directory, _, name = win_candidate.rpartition("\\")
            dirs = win_files.get(name)
            if dirs is None or directory.startswith("\\\\"):
                return None
            rel = _windows_dir_for_roots(directory, roots)
            return "legitimate_file:windows" if rel is not None and rel in dirs else None
        if "/" in v:
            directory, _, name = v.rpartition("/")
            dirs = unix_files.get(name)
            if dirs is None:
                return None
            matched = _match_unix_dir_pattern(directory or "/", dirs)
            return "legitimate_file:unix" if matched is not None else None
        if v in win_files:
            return "legitimate_file:windows"
        if v in unix_files:
            return "legitimate_file:unix"
    return None


def verify_proposal_non_regression(
    proposed_list: dict[str, Any],
    positive_cases: Sequence[tuple[str, str]],
    negative_cases: Sequence[tuple[str, str]],
) -> NonRegressionReport:
    """Verify invariants and positive/negative fixtures purely in memory."""
    never_keys, never_files = _never_listed_sets(proposed_list)
    reg_keys_raw = [str(k) for k in proposed_list.get("windows_registry_keys", [])]
    reg_keys_norm = [registry_path(k) for k in reg_keys_raw]

    all_listed_files = {
        str(name).lower()
        for family in ("windows_files", "unix_files")
        for group in proposed_list.get(family, [])
        for name in group.get("names", [])
    }
    never_listed_ok = (
        not (set(reg_keys_norm) & never_keys)
        and not (all_listed_files & never_files)
    )

    unique_entries_ok = True
    for family in ("windows_files", "unix_files"):
        pairs = [
            (str(name).lower(), str(d).lower())
            for group in proposed_list.get(family, [])
            for name in group.get("names", [])
            for d in group.get("dirs", [])
        ]
        if len(pairs) != len(set(pairs)):
            unique_entries_ok = False
            break

    sorted_registry_keys_ok = (
        reg_keys_raw == sorted(set(reg_keys_raw))
        and all(raw == norm for raw, norm in zip(reg_keys_raw, reg_keys_norm, strict=True))
    )

    positive_regressions = tuple(
        f"{etype}:{value}"
        for etype, value in positive_cases
        if _match_legitimate_in_memory(proposed_list, etype, value) is not None
    )
    negative_regressions = tuple(
        f"{etype}:{value}"
        for etype, value in negative_cases
        if _match_legitimate_in_memory(proposed_list, etype, value) is None
    )

    passed = (
        never_listed_ok
        and unique_entries_ok
        and sorted_registry_keys_ok
        and not positive_regressions
        and not negative_regressions
    )
    return NonRegressionReport(
        passed=passed,
        never_listed_ok=never_listed_ok,
        unique_entries_ok=unique_entries_ok,
        sorted_registry_keys_ok=sorted_registry_keys_ok,
        positive_regressions=positive_regressions,
        negative_regressions=negative_regressions,
    )


def default_positive_cases() -> tuple[tuple[str, str], ...]:
    """Return observables that must always keep an Indicator (never suppressed)."""
    return (
        ("registry_key", r"HKLM\SYSTEM"),
        ("registry_key", r"HKLM\SECURITY"),
        ("registry_key", r"HKLM\SAM"),
        ("registry_key", r"HKEY_LOCAL_MACHINE\SAM"),
        ("registry_key", r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc"),
        ("registry_key", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"),
        ("file", r"C:\Users\Public\svchost.exe"),
        ("file", r"C:\Windows\Temp\rundll32.exe"),
        ("file", r"\\fileserver\share\rundll32.exe"),
        ("file", "/tmp/curl"),  # noqa: S108 — literal non-regression fixture string, never opened
        ("file", "/etc/shadow"),
        ("file", "ntds.dit"),
        ("file", "lsass.dmp"),
        ("file", "schtask.exe"),
    )


def default_negative_cases() -> tuple[tuple[str, str], ...]:
    """Return known legitimate observables that must remain suppressed."""
    return (
        ("file", r"C:\Windows\System32\rundll32.exe"),
        ("file", r"C:\windows\System32\comsvcs.dll"),
        ("file", r"%SystemRoot%\System32\cmd.exe"),
        ("file", r"C:\Windows\explorer.exe"),
        ("file", "/usr/bin/curl"),
        ("file", "/home/bob/.bash_history"),
        ("registry_key", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"),
        ("registry_key", r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ("registry_key", r"HKLM\SYSTEM\ControlSet001\Services"),
    )


def _observation_from_dict(raw: dict[str, Any], index: int) -> RejectionObservation:
    if not isinstance(raw, dict):
        raise ValueError(f"Observation #{index} must be a JSON object")
    required = ("entity_type", "value", "report_id", "context_excerpt", "analyst_reason", "source")
    for field_name in required:
        if field_name not in raw or not isinstance(raw[field_name], str):
            raise ValueError(f"Observation #{index} is missing string field '{field_name}'")
    has_hash = raw.get("has_hash", False)
    if not isinstance(has_hash, bool):
        raise ValueError(f"Observation #{index} field 'has_hash' must be a boolean")
    disposition = raw.get("disposition", "unknown")
    if not isinstance(disposition, str):
        raise ValueError(f"Observation #{index} field 'disposition' must be a string")
    return RejectionObservation(
        entity_type=raw["entity_type"],
        value=raw["value"],
        report_id=raw["report_id"],
        context_excerpt=raw["context_excerpt"],
        analyst_reason=raw["analyst_reason"],
        source=raw["source"],
        disposition=disposition,
        has_hash=has_hash,
    )


def load_observations(path: Path) -> tuple[RejectionObservation, ...]:
    """Load refusal observations from a JSON or JSONL file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() == ".jsonl":
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("observations"), list):
            items = parsed["observations"]
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise ValueError(f"{file_path} must contain a JSON array or an object with 'observations'")
    return tuple(_observation_from_dict(item, idx) for idx, item in enumerate(items, start=1))


def render_proposal_markdown(
    proposal: EnrichmentProposal,
    non_regression: NonRegressionReport | None = None,
) -> str:
    """Render a human-review Markdown summary for an enrichment proposal."""
    prov = proposal.corpus_provenance
    lines = [
        "# Legitimate Observables Enrichment Proposal",
        "",
        f"- **Schema:** `{proposal.schema_version}`",
        f"- **Base list version:** `{proposal.base_list_version}` (`{proposal.base_list_sha256}`)",
        f"- **Proposed version:** `{proposal.proposed_version}`",
        f"- **Auto-apply allowed:** `{proposal.auto_apply_allowed}` (human review required)",
        f"- **Corpus:** `{prov.corpus_id}` (`{prov.corpus_version}`) — {prov.source_description}",
        f"- **Generated at:** `{prov.generated_at}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total observations | {proposal.summary.get('total_observations', 0)} |",
        f"| Proposed candidates | {proposal.summary.get('proposed_count', 0)} |",
        f"| Already listed | {proposal.summary.get('already_listed_count', 0)} |",
        f"| Rejected candidates | {proposal.summary.get('rejected_count', 0)} |",
        "",
        "## Proposed Candidates",
        "",
    ]
    if proposal.candidates:
        lines.extend([
            "| Category | Normalized value | Target dir | Reports | Evidence |",
            "| --- | --- | --- | --- | ---: |",
        ])
        for cand in proposal.candidates:
            target = cand.target_dir if cand.target_dir is not None else "—"
            reports = ", ".join(cand.distinct_reports)
            lines.append(
                f"| `{cand.category}` | `{cand.normalized_value}` | `{target}` | `{reports}` | {cand.evidence_count} |"
            )
    else:
        lines.append("No new candidates qualified for proposal.")

    lines.extend(["", "## Already Listed", ""])
    if proposal.already_listed:
        for cand in proposal.already_listed:
            target = f" (`{cand.target_dir}`)" if cand.target_dir is not None else ""
            lines.append(f"- `{cand.category}`: `{cand.normalized_value}`{target}")
    else:
        lines.append("None.")

    lines.extend(["", "## Rejected Candidates", ""])
    if proposal.rejected_candidates:
        lines.extend([
            "| Category | Value | Classification | Rejection codes | Reports |",
            "| --- | --- | --- | --- | --- |",
        ])
        for cand in proposal.rejected_candidates:
            codes = ", ".join(f"`{code}`" for code in cand.rejection_codes)
            reports = ", ".join(cand.distinct_reports) or "—"
            lines.append(
                f"| `{cand.category}` | `{cand.normalized_value}` | `{cand.classification}` "
                f"| {codes} | `{reports}` |"
            )
    else:
        lines.append("None.")

    if non_regression is not None:
        lines.extend([
            "",
            "## Non-Regression Check",
            "",
            f"- **Passed:** `{non_regression.passed}`",
            f"- **never_listed_ok:** `{non_regression.never_listed_ok}`",
            f"- **unique_entries_ok:** `{non_regression.unique_entries_ok}`",
            f"- **sorted_registry_keys_ok:** `{non_regression.sorted_registry_keys_ok}`",
            f"- **Positive regressions:** {len(non_regression.positive_regressions)}",
            f"- **Negative regressions:** {len(non_regression.negative_regressions)}",
        ])

    lines.extend(["", "## Unified Diff", "", "```diff"])
    if proposal.unified_diff:
        lines.extend(proposal.unified_diff.rstrip("\n").splitlines())
    else:
        lines.append("# No changes to legitimate_observables.json")
    lines.extend(["```", ""])
    return "\n".join(lines)
