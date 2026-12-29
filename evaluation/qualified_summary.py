"""Qualified evaluation summary schema, validators, leak guard, and renderer (#700).

Pure Python standard-library module so that it runs identically with system
``python3`` (for CI and release checks) and with the project interpreter.

It enforces the ADR-0060 separation between:

- ``dev``: tuning and ablation runs on the AnnoCTR dev split;
- ``final_test``: frozen once-per-decision / release runs (never nightly);
- ``deterministic_checks``: offline, non-LLM checks (e.g. presentation stability).

Mocked or simulated LLM runs are explicitly rejected for ``dev`` and
``final_test`` entries (error code ``mock_llm_not_qualified``).  Summaries are
also scanned for secrets, private paths, RFC 1918/loopback addresses, ``.env``
references, and restricted TLP markings, without echoing raw matched values.
"""
from __future__ import annotations

import datetime
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA_VERSION = "qualified-eval-summary/1"
VALID_TIERS: tuple[str, ...] = ("dev", "final_test", "deterministic_checks")
VALID_BADGE_STATUSES: tuple[str, ...] = ("fresh", "stale", "missing", "invalid")
DEFAULT_MAX_AGE_DAYS = 90

_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MOCK_LLM_RE = re.compile(r"\b(?:mock|fake|stub|simulated)\b", re.IGNORECASE)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")

_ATTACK_FORBIDDEN_MARKERS: tuple[str, ...] = (
    "anno-ctr",
    "annoctr",
    "boschresearch",
)

# Secret, private-data, and local-path patterns.  Matched text is NEVER echoed.
_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_token_sk", re.compile(r"sk-[A-Za-z0-9_-]{12,}")),
    ("github_token_ghp", re.compile(r"ghp_[A-Za-z0-9]{12,}")),
    ("github_token_gho", re.compile(r"gho_[A-Za-z0-9]{12,}")),
    ("github_token_pat", re.compile(r"github_pat_[A-Za-z0-9_]{12,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._-]{8,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "dotenv_reference",
        re.compile(r"(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_])"),
    ),
    (
        "secret_env_var",
        re.compile(r"CTIPARSOR_[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|KEY)"),
    ),
    ("local_path_mnt", re.compile(r"/mnt/")),
    ("local_path_home", re.compile(r"/home/")),
    ("local_path_macos_users", re.compile(r"/Users/")),
    ("local_path_windows_users", re.compile(r"[A-Za-z]:\\Users\\")),
    ("private_data_inhouse", re.compile(r"data/inhouse/")),
    ("private_data_eval", re.compile(r"data/eval/")),
    ("private_ip_192_168", re.compile(r"(?<![0-9.])192\.168\.\d{1,3}\.\d{1,3}(?![0-9.])")),
    ("private_ip_10", re.compile(r"(?<![0-9.])10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![0-9.])")),
    (
        "private_ip_172",
        re.compile(r"(?<![0-9.])172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}(?![0-9.])"),
    ),
    ("loopback_ip", re.compile(r"(?<![0-9.])127\.0\.0\.1(?![0-9.])")),
    ("restricted_tlp", re.compile(r"(?i)TLP:(?:RED|AMBER\+STRICT)")),
)


def default_recommended_cadence() -> dict[str, str]:
    """Return the default ADR-0060 cadence mapping per evaluation tier."""
    return {
        "dev": "on_change",
        "final_test": "on_release",
        "deterministic_checks": "ci",
    }


def _parse_iso_date(value: object) -> datetime.date | None:
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def _is_positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_metric_value(value: object) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, (int, float, str))


def _is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _require_mapping(data: object, context: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise ValueError(f"{context} must be a mapping")
    return data


@dataclass(frozen=True)
class EvaluationEntry:
    """Single published evaluation measurement or documented non-executed check."""

    entry_id: str
    tier: str
    title: str
    commit: str
    date: str
    corpus: str
    corpus_split: str
    model: str
    config: dict[str, Any] | str
    metrics: dict[str, float | int | str]
    report_path: str
    limits: tuple[str, ...]
    executed: bool
    non_executed_reason: str | None = None
    is_mock_llm: bool = False
    cadence: str = "on_release"
    max_age_days: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entry to a JSON-compatible dictionary."""
        config_out: dict[str, Any] | str = (
            dict(self.config) if isinstance(self.config, dict) else self.config
        )
        return {
            "entry_id": self.entry_id,
            "tier": self.tier,
            "title": self.title,
            "commit": self.commit,
            "date": self.date,
            "corpus": self.corpus,
            "corpus_split": self.corpus_split,
            "model": self.model,
            "config": config_out,
            "metrics": dict(self.metrics),
            "report_path": self.report_path,
            "limits": list(self.limits),
            "executed": self.executed,
            "non_executed_reason": self.non_executed_reason,
            "is_mock_llm": self.is_mock_llm,
            "cadence": self.cadence,
            "max_age_days": self.max_age_days,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvaluationEntry:
        """Deserialize an entry from a mapping without silently dropping fields."""
        mapping = _require_mapping(data, "entry")
        raw_limits = mapping.get("limits", ())
        if isinstance(raw_limits, (list, tuple)):
            limits = tuple(raw_limits)
        else:
            raise ValueError("entry.limits must be a list or tuple")

        raw_metrics = mapping.get("metrics", {})
        if not isinstance(raw_metrics, Mapping):
            raise ValueError("entry.metrics must be a mapping")

        raw_config = mapping.get("config", "")
        if isinstance(raw_config, Mapping):
            config: dict[str, Any] | str = dict(raw_config)
        elif isinstance(raw_config, str):
            config = raw_config
        else:
            raise ValueError("entry.config must be a mapping or string")

        raw_executed = mapping.get("executed", False)
        if not isinstance(raw_executed, bool):
            raise ValueError("entry.executed must be a boolean")

        raw_is_mock = mapping.get("is_mock_llm", False)
        if not isinstance(raw_is_mock, bool):
            raise ValueError("entry.is_mock_llm must be a boolean")

        return cls(
            entry_id=mapping.get("entry_id", ""),
            tier=mapping.get("tier", ""),
            title=mapping.get("title", ""),
            commit=mapping.get("commit", ""),
            date=mapping.get("date", ""),
            corpus=mapping.get("corpus", ""),
            corpus_split=mapping.get("corpus_split", ""),
            model=mapping.get("model", ""),
            config=config,
            metrics=dict(raw_metrics),
            report_path=mapping.get("report_path", ""),
            limits=limits,
            executed=raw_executed,
            non_executed_reason=mapping.get("non_executed_reason"),
            is_mock_llm=raw_is_mock,
            cadence=mapping.get("cadence", "on_release"),
            max_age_days=mapping.get("max_age_days"),
        )


@dataclass(frozen=True)
class SummaryPolicy:
    """ADR-0060 cadence, freshness, and budget policy embedded in the summary."""

    final_test_nightly_forbidden: bool = True
    default_max_age_days: int = DEFAULT_MAX_AGE_DAYS
    recommended_cadence: dict[str, str] = field(default_factory=default_recommended_cadence)
    budget_notes: str = (
        "Deterministic checks run in CI at zero LLM cost. Dev runs execute on changes "
        "that affect extraction or prompts (about 1.5 h on a local LLM). Final test runs "
        "execute once per frozen configuration or release candidate (never nightly)."
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy to a JSON-compatible dictionary."""
        return {
            "final_test_nightly_forbidden": self.final_test_nightly_forbidden,
            "default_max_age_days": self.default_max_age_days,
            "recommended_cadence": dict(self.recommended_cadence),
            "budget_notes": self.budget_notes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SummaryPolicy:
        """Deserialize policy from a mapping."""
        mapping = _require_mapping(data, "policy")
        nightly_forbidden = mapping.get("final_test_nightly_forbidden", True)
        if not isinstance(nightly_forbidden, bool):
            raise ValueError("policy.final_test_nightly_forbidden must be a boolean")

        raw_cadence = mapping.get("recommended_cadence", default_recommended_cadence())
        if not isinstance(raw_cadence, Mapping):
            raise ValueError("policy.recommended_cadence must be a mapping")

        return cls(
            final_test_nightly_forbidden=nightly_forbidden,
            default_max_age_days=mapping.get("default_max_age_days", DEFAULT_MAX_AGE_DAYS),
            recommended_cadence={str(k): str(v) for k, v in raw_cadence.items()},
            budget_notes=str(mapping.get("budget_notes", "")),
        )


@dataclass(frozen=True)
class SummaryBadge:
    """Computed freshness and completeness badge for a qualified summary."""

    status: str
    label: str
    reasons: tuple[str, ...]
    missing_tiers: tuple[str, ...]
    stale_entries: tuple[str, ...]
    reference_date: str
    max_age_days: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize badge to a JSON-compatible dictionary."""
        return {
            "status": self.status,
            "label": self.label,
            "reasons": list(self.reasons),
            "missing_tiers": list(self.missing_tiers),
            "stale_entries": list(self.stale_entries),
            "reference_date": self.reference_date,
            "max_age_days": self.max_age_days,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SummaryBadge:
        """Deserialize badge from a mapping."""
        mapping = _require_mapping(data, "badge")
        return cls(
            status=str(mapping.get("status", "")),
            label=str(mapping.get("label", "")),
            reasons=tuple(str(r) for r in mapping.get("reasons", ())),
            missing_tiers=tuple(str(t) for t in mapping.get("missing_tiers", ())),
            stale_entries=tuple(str(e) for e in mapping.get("stale_entries", ())),
            reference_date=str(mapping.get("reference_date", "")),
            max_age_days=int(mapping.get("max_age_days", DEFAULT_MAX_AGE_DAYS)),
        )


@dataclass(frozen=True)
class QualifiedEvaluationSummary:
    """Versioned qualified evaluation summary artifact."""

    schema_version: str
    generated_at: str
    policy: SummaryPolicy
    entries: tuple[EvaluationEntry, ...]
    badge: SummaryBadge | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the summary to a JSON-compatible dictionary."""
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "policy": self.policy.to_dict(),
            "entries": [entry.to_dict() for entry in self.entries],
        }
        if self.badge is not None:
            out["badge"] = self.badge.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> QualifiedEvaluationSummary:
        """Deserialize a summary from a mapping."""
        mapping = _require_mapping(data, "summary")
        raw_policy = mapping.get("policy")
        if raw_policy is None:
            raise ValueError("summary.policy is required")
        policy = SummaryPolicy.from_dict(raw_policy)

        raw_entries = mapping.get("entries")
        if not isinstance(raw_entries, (list, tuple)):
            raise ValueError("summary.entries must be a list or tuple")
        entries = tuple(EvaluationEntry.from_dict(item) for item in raw_entries)

        raw_badge = mapping.get("badge")
        badge = SummaryBadge.from_dict(raw_badge) if raw_badge is not None else None

        return cls(
            schema_version=mapping.get("schema_version", ""),
            generated_at=mapping.get("generated_at", ""),
            policy=policy,
            entries=entries,
            badge=badge,
        )


@dataclass(frozen=True)
class ValidationReport:
    """Complete result of validating a qualified evaluation summary."""

    valid: bool
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    leak_findings: tuple[str, ...]
    link_errors: tuple[str, ...]
    attack_script_errors: tuple[str, ...]
    badge: SummaryBadge

    def to_dict(self) -> dict[str, Any]:
        """Serialize validation report to a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "leak_findings": list(self.leak_findings),
            "link_errors": list(self.link_errors),
            "attack_script_errors": list(self.attack_script_errors),
            "badge": self.badge.to_dict(),
        }


def _scan_value(value: Any, path: str, findings: list[str]) -> None:
    if isinstance(value, str):
        for category, pattern in _LEAK_PATTERNS:
            if pattern.search(value):
                findings.append(f"{path}: forbidden pattern ({category})")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            key_str = str(key)
            for category, pattern in _LEAK_PATTERNS:
                if pattern.search(key_str):
                    findings.append(f"{path}.<key>: forbidden pattern ({category})")
            _scan_value(item, f"{path}.{key_str}", findings)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _scan_value(item, f"{path}[{index}]", findings)


def scan_for_leaks(payload: Any) -> tuple[str, ...]:
    """Recursively scan a summary or JSON payload for secrets and private data.

    Returns violation strings containing only the field path and matched
    category; raw matched values are never echoed.
    """
    target = payload.to_dict() if isinstance(payload, QualifiedEvaluationSummary) else payload
    findings: list[str] = []
    _scan_value(target, "$", findings)
    return tuple(findings)


def validate_report_links(summary: QualifiedEvaluationSummary, repo_root: Path) -> tuple[str, ...]:
    """Verify every entry's ``report_path`` stays under ``docs/eval/`` and exists."""
    errors: list[str] = []
    eval_dir = (repo_root / "docs" / "eval").resolve()
    root_resolved = repo_root.resolve()

    for idx, entry in enumerate(summary.entries):
        label = entry.entry_id or f"index={idx}"
        raw_path = entry.report_path
        if not _is_non_empty_str(raw_path):
            errors.append(f"entries[{idx}] ({label}): report_path must be a non-empty string")
            continue
        if "\\" in raw_path:
            errors.append(f"entries[{idx}] ({label}): report_path must use POSIX separators")
            continue
        if raw_path.startswith("/"):
            errors.append(f"entries[{idx}] ({label}): report_path must be repository-relative")
            continue
        posix = PurePosixPath(raw_path)
        if ".." in posix.parts:
            errors.append(f"entries[{idx}] ({label}): report_path must not contain '..'")
            continue
        if not raw_path.startswith("docs/eval/"):
            errors.append(f"entries[{idx}] ({label}): report_path must start with 'docs/eval/'")
            continue
        candidate = (root_resolved / raw_path).resolve()
        try:
            candidate.relative_to(eval_dir)
        except ValueError:
            errors.append(f"entries[{idx}] ({label}): report_path escapes docs/eval/")
            continue
        if not candidate.is_file():
            errors.append(f"entries[{idx}] ({label}): report_path does not exist: {raw_path}")
    return tuple(errors)


def verify_attack_script_no_annoctr(repo_root: Path) -> tuple[str, ...]:
    """Confirm ``scripts/download_attack.py`` contains no AnnoCTR download logic."""
    script_path = repo_root / "scripts" / "download_attack.py"
    if not script_path.is_file():
        return ("scripts/download_attack.py not found",)
    try:
        content = script_path.read_text(encoding="utf-8")
    except OSError as exc:
        return (f"scripts/download_attack.py unreadable: {exc}",)
    lowered = content.lower()
    errors: list[str] = []
    for marker in _ATTACK_FORBIDDEN_MARKERS:
        if marker in lowered:
            errors.append(
                f"scripts/download_attack.py contains forbidden AnnoCTR marker: {marker}"
            )
    return tuple(errors)


def _compute_coverage_and_staleness(
    summary: QualifiedEvaluationSummary,
    *,
    ref_date: datetime.date | None,
    max_age_days: int,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    executed = [entry for entry in summary.entries if entry.executed]
    present_tiers = {entry.tier for entry in executed}
    missing_tiers = tuple(tier for tier in VALID_TIERS if tier not in present_tiers)
    stale_entries: list[str] = []
    if ref_date is not None:
        for entry in executed:
            entry_date = _parse_iso_date(entry.date)
            if entry_date is None:
                continue
            limit = (
                entry.max_age_days
                if entry.max_age_days is not None and _is_positive_int(entry.max_age_days)
                else max_age_days
            )
            age_days = (ref_date - entry_date).days
            if age_days > limit:
                stale_entries.append(f"{entry.entry_id} ({age_days}d > {limit}d)")
    return missing_tiers, tuple(stale_entries)


def evaluate_badge(
    summary: QualifiedEvaluationSummary,
    *,
    reference_date: str,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    has_invalid_errors: bool = False,
) -> SummaryBadge:
    """Compute badge status with strict precedence: invalid > missing > stale > fresh."""
    ref_date = _parse_iso_date(reference_date)
    effective_max_age = max_age_days if _is_positive_int(max_age_days) else DEFAULT_MAX_AGE_DAYS
    missing_tiers, stale_entries = _compute_coverage_and_staleness(
        summary,
        ref_date=ref_date,
        max_age_days=effective_max_age,
    )

    if has_invalid_errors or ref_date is None:
        reasons = ["Summary failed validation"]
        if ref_date is None:
            reasons.append(f"Invalid reference_date: {reference_date!r}")
        return SummaryBadge(
            status="invalid",
            label="Invalid",
            reasons=tuple(reasons),
            missing_tiers=missing_tiers,
            stale_entries=stale_entries,
            reference_date=reference_date,
            max_age_days=effective_max_age,
        )

    executed = [entry for entry in summary.entries if entry.executed]
    if not executed or missing_tiers:
        if not executed:
            reasons = ["No executed evaluation entries present"]
        else:
            reasons = [f"Missing executed entries for required tier(s): {', '.join(missing_tiers)}"]
        return SummaryBadge(
            status="missing",
            label="Missing",
            reasons=tuple(reasons),
            missing_tiers=missing_tiers,
            stale_entries=stale_entries,
            reference_date=reference_date,
            max_age_days=effective_max_age,
        )

    if stale_entries:
        return SummaryBadge(
            status="stale",
            label="Stale",
            reasons=(f"Stale executed entries: {', '.join(stale_entries)}",),
            missing_tiers=(),
            stale_entries=stale_entries,
            reference_date=reference_date,
            max_age_days=effective_max_age,
        )

    return SummaryBadge(
        status="fresh",
        label="Fresh",
        reasons=(f"All required tiers have executed entries within {effective_max_age}d",),
        missing_tiers=(),
        stale_entries=(),
        reference_date=reference_date,
        max_age_days=effective_max_age,
    )


def validate_summary(
    summary: QualifiedEvaluationSummary,
    *,
    repo_root: Path | None = None,
    reference_date: str | None = None,
    max_age_days: int | None = None,
    check_attack_script: bool = False,
) -> ValidationReport:
    """Validate schema, ADR-0060 policy, mock-LLM ban, leaks, links, and freshness."""
    errors: list[str] = []
    warnings: list[str] = []

    if summary.schema_version != SCHEMA_VERSION:
        errors.append(
            f"schema_version must be {SCHEMA_VERSION!r}, got {summary.schema_version!r}"
        )

    if _parse_iso_date(summary.generated_at) is None:
        errors.append(f"generated_at must be a valid ISO YYYY-MM-DD date, got {summary.generated_at!r}")

    if not summary.policy.final_test_nightly_forbidden:
        errors.append("policy.final_test_nightly_forbidden must be True (ADR-0060)")

    if not _is_positive_int(summary.policy.default_max_age_days):
        errors.append("policy.default_max_age_days must be a positive integer")

    effective_max_age = (
        max_age_days
        if max_age_days is not None
        else summary.policy.default_max_age_days
        if _is_positive_int(summary.policy.default_max_age_days)
        else DEFAULT_MAX_AGE_DAYS
    )
    if not _is_positive_int(effective_max_age):
        errors.append("max_age_days must be a positive integer")
        effective_max_age = DEFAULT_MAX_AGE_DAYS

    effective_ref_date = (
        reference_date
        if reference_date is not None
        else summary.generated_at
        if _parse_iso_date(summary.generated_at) is not None
        else datetime.date.today().isoformat()
    )
    if _parse_iso_date(effective_ref_date) is None:
        errors.append(f"reference_date must be a valid ISO YYYY-MM-DD date, got {effective_ref_date!r}")

    seen_ids: set[str] = set()
    for idx, entry in enumerate(summary.entries):
        label = entry.entry_id if _is_non_empty_str(entry.entry_id) else f"index={idx}"

        if not _is_non_empty_str(entry.entry_id):
            errors.append(f"entries[{idx}]: entry_id must be a non-empty string")
        elif entry.entry_id in seen_ids:
            errors.append(f"entries[{idx}] ({label}): duplicate entry_id")
        else:
            seen_ids.add(entry.entry_id)

        if entry.tier not in VALID_TIERS:
            errors.append(
                f"entries[{idx}] ({label}): invalid tier {entry.tier!r}; "
                f"expected one of {VALID_TIERS}"
            )

        if not _is_non_empty_str(entry.title):
            errors.append(f"entries[{idx}] ({label}): title must be non-empty")

        if not isinstance(entry.commit, str) or not _COMMIT_RE.fullmatch(entry.commit):
            errors.append(
                f"entries[{idx}] ({label}): commit must be 7-40 lowercase hex chars, "
                f"got {entry.commit!r}"
            )

        if _parse_iso_date(entry.date) is None:
            errors.append(
                f"entries[{idx}] ({label}): date must be a valid ISO YYYY-MM-DD date, "
                f"got {entry.date!r}"
            )

        if not _is_non_empty_str(entry.corpus):
            errors.append(f"entries[{idx}] ({label}): corpus must be non-empty")

        if not _is_non_empty_str(entry.corpus_split):
            errors.append(f"entries[{idx}] ({label}): corpus_split must be non-empty")

        if not _is_non_empty_str(entry.model):
            errors.append(f"entries[{idx}] ({label}): model must be non-empty")

        if isinstance(entry.config, dict):
            if not entry.config:
                errors.append(f"entries[{idx}] ({label}): config dict must be non-empty")
        elif isinstance(entry.config, str):
            if not entry.config.strip():
                errors.append(f"entries[{idx}] ({label}): config string must be non-empty")
        else:
            errors.append(f"entries[{idx}] ({label}): config must be a dict or string")

        if not isinstance(entry.metrics, dict):
            errors.append(f"entries[{idx}] ({label}): metrics must be a dict")
        else:
            if entry.executed and not entry.metrics:
                errors.append(f"entries[{idx}] ({label}): executed entry must have non-empty metrics")
            for metric_key, metric_val in entry.metrics.items():
                if not _is_non_empty_str(metric_key):
                    errors.append(f"entries[{idx}] ({label}): metric key must be non-empty")
                if not _is_metric_value(metric_val):
                    errors.append(
                        f"entries[{idx}] ({label}): metric {metric_key!r} must be int, float, or str"
                    )

        if not isinstance(entry.limits, (list, tuple)) or not entry.limits:
            errors.append(f"entries[{idx}] ({label}): limits must be a non-empty sequence")
        elif not all(_is_non_empty_str(item) for item in entry.limits):
            errors.append(f"entries[{idx}] ({label}): every limit must be a non-empty string")

        if not isinstance(entry.executed, bool):
            errors.append(f"entries[{idx}] ({label}): executed must be a boolean")
        elif not entry.executed and not _is_non_empty_str(entry.non_executed_reason):
            errors.append(
                f"entries[{idx}] ({label}): non_executed_reason is required when executed=False"
            )

        if not _is_non_empty_str(entry.cadence):
            errors.append(f"entries[{idx}] ({label}): cadence must be non-empty")
        elif entry.tier == "final_test" and entry.cadence.strip().lower() == "nightly":
            errors.append(
                f"entries[{idx}] ({label}): nightly final_test reruns are forbidden (ADR-0060)"
            )

        if entry.max_age_days is not None and not _is_positive_int(entry.max_age_days):
            errors.append(f"entries[{idx}] ({label}): max_age_days must be a positive integer or None")

        if entry.tier in ("dev", "final_test"):
            normalized_model = (
                _CAMEL_BOUNDARY_RE.sub(r"\1 \2", entry.model)
                if isinstance(entry.model, str)
                else ""
            )
            has_mock_marker = bool(_MOCK_LLM_RE.search(normalized_model))
            if entry.is_mock_llm or has_mock_marker:
                errors.append(
                    f"entries[{idx}] ({label}): mock_llm_not_qualified — mocked or simulated "
                    f"LLM runs are rejected for tier {entry.tier!r}"
                )

    leak_findings = scan_for_leaks(summary.to_dict())
    link_errors = validate_report_links(summary, repo_root) if repo_root is not None else ()
    attack_script_errors = (
        verify_attack_script_no_annoctr(repo_root)
        if check_attack_script and repo_root is not None
        else ()
    )

    if repo_root is None:
        warnings.append("report links were not verified on disk (no repo_root supplied)")

    has_invalid = bool(errors or leak_findings or link_errors or attack_script_errors)
    badge = evaluate_badge(
        summary,
        reference_date=effective_ref_date,
        max_age_days=effective_max_age,
        has_invalid_errors=has_invalid,
    )
    return ValidationReport(
        valid=not has_invalid,
        errors=tuple(errors),
        warnings=tuple(warnings),
        leak_findings=leak_findings,
        link_errors=link_errors,
        attack_script_errors=attack_script_errors,
        badge=badge,
    )


def build_default_qualified_summary(
    repo_root: Path,
    *,
    reference_date: str | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> QualifiedEvaluationSummary:
    """Build the grounded public qualified summary from checked-in ``docs/eval/`` reports."""
    del repo_root  # reserved for callers passing repo_root; validated separately
    ref_date = reference_date if reference_date is not None else datetime.date.today().isoformat()
    policy = SummaryPolicy(
        final_test_nightly_forbidden=True,
        default_max_age_days=max_age_days,
        recommended_cadence=default_recommended_cadence(),
        budget_notes=(
            "Deterministic checks run in CI at zero LLM cost. Dev runs execute on changes "
            "that affect extraction or prompts (about 1.5 h on a local LLM). Final test runs "
            "execute once per frozen configuration or release candidate (never nightly)."
        ),
    )

    entries = (
        EvaluationEntry(
            entry_id="annoctr-test-mistral-5-nano",
            tier="final_test",
            title="AnnoCTR test split (qualified configuration, ADR-0159)",
            commit="1cae1991",
            date="2026-12-29",
            corpus="AnnoCTR (cyber layer)",
            corpus_split="test",
            model="mistral-5-nano",
            config={
                "llm_provider": "vllm",
                "vllm_enable_thinking": True,
                "llm_temperature": 0.6,
                "llm_seed": 13,
                "llm_max_output_tokens": 16384,
                "llm_parallelism": 4,
                "attack_release": "19.2",
                "cyner": "enabled",
                "prompt_fingerprint": "f92e8a1e502adf90",
            },
            metrics={
                "reports": 34,
                "gold_parent_techniques": 332,
                "ttp_precision": 0.712,
                "ttp_recall": 0.699,
                "ttp_f1_parent_micro": 0.705,
                "ttp_f1_per_document": 0.583,
                "ttp_exact_id_f1": 0.456,
                "seconds_per_report": 244.0,
            },
            report_path="docs/eval/mistral-5-nano-2026-12.md",
            limits=(
                "Clean-text benchmark only; does not measure IoCs, relationships, or PDF/OCR/table ingestion.",
                "One reading of the test split (ADR-0060): no spread between runs.",
                "CyNER was on; the shipped image has it off (ADR-0099).",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="on_release",
        ),
        EvaluationEntry(
            entry_id="inhouse-mistral-5-nano",
            tier="final_test",
            title="In-house bundle set, two runs (qualified configuration, ADR-0159)",
            commit="1cae1991",
            date="2026-12-29",
            corpus="In-house CTI report bundle set (annotation of 2026-11-07)",
            corpus_split="final_test",
            model="mistral-5-nano",
            config={
                "llm_provider": "vllm",
                "vllm_enable_thinking": True,
                "llm_temperature": 0.6,
                "llm_seed": "13, 14",
                "llm_max_output_tokens": 16384,
                "llm_parallelism": 4,
                "attack_release": "19.2",
                "cyner": "enabled",
                "prompt_fingerprint": "f92e8a1e502adf90",
                "vision_provider": "vllm",
                "score_format": "inhouse-score/3",
                "source": "bundle",
            },
            metrics={
                "reports_scored": "8/8",
                "ioc_f1": "0.603, 0.603",
                "technique_f1": "0.728, 0.706",
                "relations_covered_f1": "0.360, 0.403",
                "relations_stated_f1": "0.307, 0.348",
            },
            report_path="docs/eval/mistral-5-nano-2026-12.md",
            limits=(
                "Small AI-assisted set (8 reports), arbitrated by one person.",
                "CyNER was on; the shipped image has it off (ADR-0099).",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="on_release",
        ),
        EvaluationEntry(
            entry_id="annoctr-dev-mistral-5-nano",
            tier="dev",
            title="AnnoCTR dev split (qualified configuration, ADR-0159)",
            commit="1cae1991",
            date="2026-12-29",
            corpus="AnnoCTR (cyber layer)",
            corpus_split="dev",
            model="mistral-5-nano",
            config={
                "llm_provider": "vllm",
                "vllm_enable_thinking": True,
                "llm_temperature": 0.6,
                "llm_seed": 13,
                "llm_max_output_tokens": 16384,
                "llm_parallelism": 4,
                "attack_release": "19.2",
                "cyner": "enabled",
                "prompt_fingerprint": "f92e8a1e502adf90",
            },
            metrics={
                "reports": 16,
                "gold_parent_techniques": 129,
                "ttp_precision": 0.585,
                "ttp_recall": 0.612,
                "ttp_f1_parent_micro": 0.599,
                "ttp_f1_per_document": 0.5,
                "ttp_exact_id_f1": 0.252,
                "seconds_per_report": 330.5,
            },
            report_path="docs/eval/mistral-5-nano-2026-12.md",
            limits=(
                "Dev split only (16 reports, 129 document-level parent techniques).",
                "Does not measure IoCs, relationships, or PDF/OCR/table ingestion.",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="on_change",
        ),
        EvaluationEntry(
            entry_id="inhouse-gold-v2-2026-12-13",
            tier="final_test",
            title="In-house bundle reference re-measure (gold v2)",
            commit="d3744be4",
            date="2026-12-13",
            corpus="In-house CTI report bundle set (gold v2)",
            corpus_split="final_test",
            model="vLLM qwen4-35b-a3b (RadixArk/Qwen4-35B-A3B-NVFP4)",
            config={
                "llm_provider": "vllm",
                "vllm_enable_thinking": False,
                "llm_temperature": 0,
                "llm_seed": 13,
                "llm_timeout": 600,
                "vision_provider": "vllm",
                "attack_release": "19.2",
                "score_format": "inhouse-score/3",
                "source": "bundle",
                "prompt_fingerprint": "272c6150c08be785",
            },
            metrics={
                "reports_scored": "8/8",
                "ioc_f1": 0.5638,
                "technique_precision": 0.7722,
                "technique_recall": 0.607,
                "technique_f1": 0.6797,
                "relations_stated_precision": 0.2075,
                "relations_stated_recall": 0.4,
                "relations_stated_f1": 0.2732,
                "negative_cases_violated": "9/36",
                "observables_exported": "0/15",
                "total_seconds": 8016.7,
            },
            report_path="docs/eval/inhouse-bundle-2026-12-13.md",
            limits=(
                (
                    "Non-qualified reference re-measure: model qwen4-35b-a3b differs from "
                    "the ADR-0100 qualified model Inferact/Qwen3.8-27B-NVFP4."
                ),
                (
                    "Small AI-assisted pilot set (8 reports); delta against "
                    "qualified-vllm-inhouse-2 mixes code and model changes and is not attributable."
                ),
                (
                    "No enrichment relations are annotated in gold v2, so "
                    "relations.with_enrichment equals relations.stated by construction."
                ),
                "Run manifest records no commit; recorded commit is the evaluation worktree HEAD (base 739be178).",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="on_release",
        ),
        EvaluationEntry(
            entry_id="annoctr-test-sel-dcd685e",
            tier="final_test",
            title="AnnoCTR test split (frozen select configuration)",
            commit="dcd685e",
            date="2026-10-11",
            corpus="AnnoCTR (cyber layer)",
            corpus_split="test",
            model="vLLM Inferact/Qwen3.8-27B-NVFP4",
            config={
                "ttp_mode": "select",
                "llm_temperature": 0,
                "llm_seed": 13,
                "llm_parallelism": 1,
                "thinking": "off",
                "ttp_retrieval_exclude_cited": True,
            },
            metrics={
                "reports": 34,
                "gold_parent_techniques": 332,
                "ttp_precision": 0.679,
                "ttp_recall": 0.702,
                "ttp_f1_parent_micro": 0.69,
                "ttp_f1_per_document": 0.565,
                "ttp_exact_id_f1": 0.415,
                "candidate_ceiling": 0.895,
                "quotes_found_ratio": 1.0,
                "seconds_per_report": 366.9,
            },
            report_path="docs/eval/baseline-2026-10.md",
            limits=(
                "Clean-text benchmark only; does not measure IoCs, relationships, or PDF/OCR/table ingestion.",
                (
                    "Run once per frozen configuration under ADR-0060; three reports were "
                    "resumed after a temporary server outage."
                ),
                "Quote presence does not prove semantic support for the claimed technique.",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="on_release",
        ),
        EvaluationEntry(
            entry_id="annoctr-dev-sel-dcd685e",
            tier="dev",
            title="AnnoCTR dev split (frozen select configuration)",
            commit="dcd685e",
            date="2026-10-11",
            corpus="AnnoCTR (cyber layer)",
            corpus_split="dev",
            model="vLLM Inferact/Qwen3.8-27B-NVFP4",
            config={
                "ttp_mode": "select",
                "llm_temperature": 0,
                "llm_seed": 13,
                "llm_parallelism": 1,
                "thinking": "off",
                "ttp_retrieval_exclude_cited": True,
            },
            metrics={
                "reports": 16,
                "gold_parent_techniques": 129,
                "ttp_precision": 0.571,
                "ttp_recall": 0.651,
                "ttp_f1_parent_micro": 0.609,
                "ttp_f1_per_document": 0.513,
                "ttp_exact_id_f1": 0.229,
                "candidate_ceiling": 0.954,
                "quotes_found_ratio": 1.0,
            },
            report_path="docs/eval/baseline-2026-10.md",
            limits=(
                "Dev split only (16 reports, 129 document-level parent techniques).",
                "Does not measure IoCs, relationships, or PDF/OCR/table ingestion.",
                "Timing on this re-run was not isolated due to shared CPU load.",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="on_change",
        ),
        EvaluationEntry(
            entry_id="presentation-stability-1393",
            tier="deterministic_checks",
            title="Presentation stability bench (#1393)",
            commit="9119ee58",
            date="2026-12-23",
            corpus="Synthetic presentation stability suite (#1393)",
            corpus_split="synthetic",
            model="none (deterministic stages 1, 2, 3r, 4)",
            config={
                "stages": "1,2,3r,4",
                "llm": "disabled",
                "cyner": "disabled",
                "gliner": "disabled",
                "spacy": "disabled",
                "database": "none",
            },
            metrics={
                "variants_conforming": 8,
                "variants_known_defect": 1,
                "variants_unexpected": 0,
                "negation_witness": "pass",
            },
            report_path="docs/eval/presentation-stability.md",
            limits=(
                "Synthetic texts only; does not measure real-document extraction or LLM variability.",
                "One known defect remains marked (#1392: defanged domain beside asp.net).",
                "Quote text formatting across line breaks is not compared.",
            ),
            executed=True,
            non_executed_reason=None,
            is_mock_llm=False,
            cadence="ci",
        ),
        EvaluationEntry(
            entry_id="review-effort-human-pilot-946",
            tier="dev",
            title="Human review-effort before/after pilot (#946 tranche 1.3)",
            commit="3508bdda",
            date="2026-12-22",
            corpus="Local measurement database (read-only decision log)",
            corpus_split="pilot",
            model="none (read-only SQL journal aggregation)",
            config={
                "read_only": True,
                "pause_threshold_seconds": 300,
                "slice": "1.2 measured; 1.3 human pilot pending",
            },
            metrics={},
            report_path="docs/eval/review-effort.md",
            limits=(
                (
                    "All 392 decisions logged on the local measurement database were "
                    "auto_policy; no human session recorded yet."
                ),
                "Manual additions and edits require audit_events for timestamps.",
            ),
            executed=False,
            non_executed_reason=(
                "No human review session has been recorded yet (392/392 logged decisions are "
                "auto_policy); the before/after human review pilot (#946 tranche 1.3) is pending."
            ),
            is_mock_llm=False,
            cadence="manual",
        ),
    )

    draft = QualifiedEvaluationSummary(
        schema_version=SCHEMA_VERSION,
        generated_at=ref_date,
        policy=policy,
        entries=entries,
        badge=None,
    )
    badge = evaluate_badge(draft, reference_date=ref_date, max_age_days=max_age_days)
    return QualifiedEvaluationSummary(
        schema_version=draft.schema_version,
        generated_at=draft.generated_at,
        policy=draft.policy,
        entries=draft.entries,
        badge=badge,
    )


def _format_cell(value: object) -> str:
    text = str(value).replace("|", "\\|").replace("\n", " ")
    return text


def _format_metrics(metrics: Mapping[str, float | int | str]) -> str:
    if not metrics:
        return "—"
    return "; ".join(f"`{k}`={_format_cell(v)}" for k, v in metrics.items())


def _format_config(config: dict[str, Any] | str) -> str:
    if isinstance(config, str):
        return _format_cell(config)
    return "; ".join(f"`{k}`={_format_cell(v)}" for k, v in config.items())


def _tier_table(entries: list[EvaluationEntry]) -> list[str]:
    if not entries:
        return ["_No executed entries recorded for this tier._"]
    lines = [
        "| Entry | Commit | Date | Corpus / Split | Model | Config | Metrics | Cadence | Report |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for entry in entries:
        report_link = entry.report_path
        if report_link.startswith("docs/eval/"):
            rel = report_link.removeprefix("docs/eval/")
            report_cell = f"[{rel}]({rel})"
        else:
            report_cell = f"`{report_link}`"
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{_format_cell(entry.entry_id)}`",
                    f"`{_format_cell(entry.commit)}`",
                    f"`{_format_cell(entry.date)}`",
                    f"{_format_cell(entry.corpus)} (`{_format_cell(entry.corpus_split)}`)",
                    _format_cell(entry.model),
                    _format_config(entry.config),
                    _format_metrics(entry.metrics),
                    f"`{_format_cell(entry.cadence)}`",
                    report_cell,
                ]
            )
            + " |"
        )
    return lines


def render_summary_markdown(
    summary: QualifiedEvaluationSummary,
    validation: ValidationReport | None = None,
) -> str:
    """Render a qualified evaluation summary as Markdown."""
    badge = validation.badge if validation is not None else summary.badge
    if badge is None:
        badge = evaluate_badge(
            summary,
            reference_date=summary.generated_at,
            max_age_days=summary.policy.default_max_age_days,
        )

    lines: list[str] = [
        f"## Badge: `{badge.status}` ({badge.label})",
        "",
        f"- **Schema version:** `{summary.schema_version}`",
        f"- **Generated at:** `{summary.generated_at}`",
        f"- **Reference date:** `{badge.reference_date}` (max age: `{badge.max_age_days}` days)",
        f"- **Missing tiers:** {', '.join(f'`{t}`' for t in badge.missing_tiers) if badge.missing_tiers else 'none'}",
        f"- **Stale entries:** {', '.join(f'`{s}`' for s in badge.stale_entries) if badge.stale_entries else 'none'}",
    ]
    for reason in badge.reasons:
        lines.append(f"- **Reason:** {_format_cell(reason)}")

    if validation is not None:
        lines.append(f"- **Validation passed:** `{'yes' if validation.valid else 'no'}`")
        for err in (
            *validation.errors,
            *validation.leak_findings,
            *validation.link_errors,
            *validation.attack_script_errors,
        ):
            lines.append(f"- **Error:** {_format_cell(err)}")

    lines.extend(
        [
            "",
            "## ADR-0060 separation policy (cadence and budget)",
            "",
            f"- **Nightly `final_test` forbidden:** `{'yes' if summary.policy.final_test_nightly_forbidden else 'no'}`",
            f"- **Default max age:** `{summary.policy.default_max_age_days}` days",
            "- **Recommended cadence:** "
            + ", ".join(
                f"`{tier}`=`{cadence}`"
                for tier, cadence in summary.policy.recommended_cadence.items()
            ),
            f"- **Budget:** {summary.policy.budget_notes}",
        ]
    )

    executed_by_tier: dict[str, list[EvaluationEntry]] = {tier: [] for tier in VALID_TIERS}
    not_executed: list[EvaluationEntry] = []
    for entry in summary.entries:
        if entry.executed and entry.tier in executed_by_tier:
            executed_by_tier[entry.tier].append(entry)
        elif not entry.executed:
            not_executed.append(entry)

    tier_headings = (
        ("final_test", "Final Test"),
        ("dev", "Dev"),
        ("deterministic_checks", "Deterministic Checks"),
    )
    for tier_key, heading in tier_headings:
        lines.extend(["", f"## {heading}", ""])
        lines.extend(_tier_table(executed_by_tier[tier_key]))

    lines.extend(["", "## Limits and non-executed entries", ""])
    for entry in summary.entries:
        if entry.executed:
            for limit in entry.limits:
                lines.append(f"- **`{entry.entry_id}`:** {_format_cell(limit)}")
    if not_executed:
        lines.append("")
        lines.append("### Non-executed entries")
        lines.append("")
        for entry in not_executed:
            reason = entry.non_executed_reason or "(reason missing)"
            lines.append(
                f"- **`{entry.entry_id}`** (`{entry.tier}`, `{entry.report_path}`): "
                f"{_format_cell(reason)}"
            )
            for limit in entry.limits:
                lines.append(f"  - Limit: {_format_cell(limit)}")
    else:
        lines.append("- No non-executed entries recorded.")

    lines.extend(
        [
            "",
            "## Reproducible validation commands",
            "",
            "```bash",
            "python3 scripts/publish_eval_summary.py --build-default --check-repo --validate",
            (
                "python3 scripts/publish_eval_summary.py --build-default --check-repo "
                "--validate --fail-on-stale --fail-on-missing"
            ),
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


def summary_to_json(summary: QualifiedEvaluationSummary) -> str:
    """Serialize a qualified evaluation summary to canonical indented JSON."""
    return json.dumps(summary.to_dict(), indent=2, sort_keys=False) + "\n"


def load_summary_from_dict(data: Mapping[str, Any]) -> QualifiedEvaluationSummary:
    """Load a qualified evaluation summary from a parsed mapping."""
    return QualifiedEvaluationSummary.from_dict(data)


def load_summary_from_json(raw_json: str) -> QualifiedEvaluationSummary:
    """Load a qualified evaluation summary from a JSON string."""
    parsed = json.loads(raw_json)
    return load_summary_from_dict(parsed)
