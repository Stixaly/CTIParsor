#!/usr/bin/env python3
"""Consolidate dependency check coverage, freshness, exceptions, and advisories (#1468).

Produces an offline-first dashboard across all six supply-chain ecosystems tracked
by CTIParsor (#1459-#1467):
  1. python
  2. frontend
  3. container-images
  4. github-actions
  5. nlp-models
  6. cti-corpora

Uses only the Python 3.12+ standard library and PyYAML (installed by
``requirements/requirements-docs.lock.txt`` in CI). Makes zero network calls.
Maintainer-only output fails closed unless both an authorized role and the
``security:read`` scope are supplied.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from collections.abc import Collection, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

Audience = Literal["public", "maintainer"]
EcosystemStatus = Literal[
    "passed_clean",
    "passed_with_findings",
    "ran_findings_elsewhere",
    "stale",
    "collection_failed",
    "no_results",
]

STATUS_PASSED_CLEAN: EcosystemStatus = "passed_clean"
STATUS_PASSED_WITH_FINDINGS: EcosystemStatus = "passed_with_findings"
# The check ran and does not fail on all it finds: its findings are read on its own page.
STATUS_RAN: EcosystemStatus = "ran_findings_elsewhere"
STATUS_STALE: EcosystemStatus = "stale"
STATUS_COLLECTION_FAILED: EcosystemStatus = "collection_failed"
STATUS_NO_RESULTS: EcosystemStatus = "no_results"

ECOSYSTEM_ORDER: tuple[str, ...] = (
    "python",
    "frontend",
    "container-images",
    "github-actions",
    "nlp-models",
    "cti-corpora",
)

PYTHON_LOCKS: tuple[str, ...] = (
    "requirements.lock.txt",
    "requirements-torch.lock.txt",
    "requirements-api.lock.txt",
    "requirements-ci.lock.txt",
    "requirements-audit.lock.txt",
    "requirements-uv.lock.txt",
    "requirements-opencti.lock.txt",
    "requirements-docs.lock.txt",
)

DEFAULT_SLA_DAYS: dict[str, int] = {
    "python": 8,
    "frontend": 8,
    "container-images": 8,
    "github-actions": 8,
    "nlp-models": 8,
    "cti-corpora": 8,
}
QUARTERLY_LOCK_SLA_DAYS = 95

TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})
OFFLINE_ENV_VARS: tuple[str, ...] = (
    "CTIPARSOR_OFFLINE",
    "HF_HUB_OFFLINE",
    "TRANSFORMERS_OFFLINE",
)

AUTHORIZED_MAINTAINER_ROLES = frozenset({"maintainer", "admin"})
REQUIRED_MAINTAINER_SCOPE = "security:read"

MAINTAINER_ONLY_KEYS = frozenset(
    {
        "private_notes",
        "internal_notes",
        "internal_url",
        "internal_urls",
        "private_corpora",
        "private_corpus_details",
        "raw_comment",
        "raw_comments",
        "maintainer_notes",
        "maintainer_details",
    }
)

RUN_URL_RE = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/\d+")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
REVIEWED_DATE_RE = re.compile(r"\breviewed\s+(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
)

SEVERITY_RANK: dict[str, int] = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class AccessDeniedError(PermissionError):
    """Raised when maintainer-only dashboard data is requested without authorization."""


@dataclass(frozen=True)
class ExpiringException:
    ecosystem: str
    scanner: str
    source_file: str
    advisory_id: str
    package: str | None
    version: str | None
    expires: str | None
    review_date: str | None
    days_remaining: int | None
    status: Literal["expired", "expiring_soon", "active", "no_expiry"]
    reason: str
    locks: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EcosystemSummary:
    ecosystem: str
    status: EcosystemStatus
    last_success_at: str | None
    analyzed_revision: str | None
    freshness_sla_days: int
    refresh_cadence: str
    findings_count: int | None
    pending_updates: int | None
    pending_update_items: list[dict[str, Any]] | None
    coverage_gaps: list[str]
    expiring_exceptions: list[dict[str, Any]]
    sources: list[str]
    collection_errors: list[str]
    secondary_sla_days: int | None = None
    run_url: str | None = None
    maintainer_details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _UnionFind:
    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def find(self, item: str) -> str:
        if item not in self._parent:
            self._parent[item] = item
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[item] != root:
            nxt = self._parent[item]
            self._parent[item] = root
            item = nxt
        return root

    def union(self, a: str, b: str) -> None:
        ra = self.find(a)
        rb = self.find(b)
        if ra != rb:
            self._parent[rb] = ra


def authorize_maintainer_access(role: str | None, scopes: Collection[str] = ()) -> bool:
    """Return True iff the caller holds an authorized role AND ``security:read`` scope.

    Fails closed when role or scope is missing or unrecognized.
    """
    norm_role = (role or "").strip().lower()
    norm_scopes = {s.strip().lower() for s in scopes if isinstance(s, str) and s.strip()}
    return norm_role in AUTHORIZED_MAINTAINER_ROLES and REQUIRED_MAINTAINER_SCOPE in norm_scopes


def redact_secrets(text: str) -> str:
    """Replace credential and token patterns with ``[REDACTED]``."""
    out = text
    for pattern, replacement in SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def sanitize_payload(value: Any, *, audience: Audience) -> Any:
    """Redact secret patterns everywhere and strip maintainer-only keys for public output."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [sanitize_payload(item, audience=audience) for item in value]
    if isinstance(value, tuple):
        return [sanitize_payload(item, audience=audience) for item in value]
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if audience == "public" and key_str in MAINTAINER_ONLY_KEYS:
                continue
            cleaned[key_str] = sanitize_payload(item, audience=audience)
        return cleaned
    return value


def _detect_offline(explicit_offline: bool) -> tuple[bool, str | None]:
    if explicit_offline:
        return True, "--offline flag"
    for name in OFFLINE_ENV_VARS:
        raw = os.getenv(name, "").strip()
        if raw.lower() in TRUTHY_ENV:
            return True, f"{name}={raw}"
    return False, None


def _parse_iso_datetime(raw: str | date | datetime | None) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo else raw.replace(tzinfo=UTC)
    if isinstance(raw, date):
        return datetime(raw.year, raw.month, raw.day, tzinfo=UTC)
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _parse_iso_date(raw: object) -> date | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None
    return None


def _normalize_severity(raw: object) -> str:
    if not isinstance(raw, str):
        return "UNKNOWN"
    norm = raw.strip().upper()
    if norm == "MODERATE":
        return "MODERATE"
    if norm in SEVERITY_RANK:
        return norm
    return "UNKNOWN"


def _canonical_id_sort_key(advisory_id: str) -> tuple[int, str]:
    upper = advisory_id.upper()
    if upper.startswith("CVE-"):
        return (0, upper)
    if upper.startswith("GHSA-"):
        return (1, upper)
    if upper.startswith("PYSEC-"):
        return (2, upper)
    if upper.startswith("RUSTSEC-"):
        return (3, upper)
    return (4, upper)


def _as_str_list(value: object) -> list[str]:
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, list | tuple | set):
        return [str(v).strip() for v in value if isinstance(v, str) and v.strip()]
    return []


def deduplicate_advisories(advisories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate advisories by canonical ID or shared alias across files and scanners.

    Uses union-find over CVE/GHSA/PYSEC/RUSTSEC aliases so transitive chains collapse
    into a single row while preserving every affected ecosystem, environment, file,
    scanner, package, alias, and the maximum severity.
    """
    if not advisories:
        return []

    uf = _UnionFind()
    entry_tokens: list[list[str]] = []

    for idx, adv in enumerate(advisories):
        raw_ids: list[str] = []
        primary = adv.get("id")
        if isinstance(primary, str) and primary.strip():
            raw_ids.append(primary.strip())
        raw_ids.extend(_as_str_list(adv.get("aliases")))
        unique_ids = sorted(set(raw_ids))
        if not unique_ids:
            unique_ids = [f"__UNKEYED__:{idx}"]
        for token in unique_ids:
            uf.find(token)
        first = unique_ids[0]
        for token in unique_ids[1:]:
            uf.union(first, token)
        entry_tokens.append(unique_ids)

    clusters: dict[str, list[int]] = {}
    for idx, tokens in enumerate(entry_tokens):
        root = uf.find(tokens[0])
        clusters.setdefault(root, []).append(idx)

    merged_rows: list[dict[str, Any]] = []
    for indices in clusters.values():
        all_aliases: set[str] = set()
        ecosystems: set[str] = set()
        environments: set[str] = set()
        files: set[str] = set()
        scanners: set[str] = set()
        packages: set[str] = set()
        private_notes: list[str] = []
        internal_urls: list[str] = []
        summaries: list[str] = []
        max_sev = "UNKNOWN"
        max_rank = -1

        for idx in indices:
            adv = advisories[idx]
            for token in entry_tokens[idx]:
                if not token.startswith("__UNKEYED__:"):
                    all_aliases.add(token)

            ecosystems.update(_as_str_list(adv.get("ecosystem")))
            ecosystems.update(_as_str_list(adv.get("ecosystems")))
            environments.update(_as_str_list(adv.get("environment")))
            environments.update(_as_str_list(adv.get("environments")))
            files.update(_as_str_list(adv.get("file")))
            files.update(_as_str_list(adv.get("files")))
            scanners.update(_as_str_list(adv.get("scanner")))
            scanners.update(_as_str_list(adv.get("scanners")))
            packages.update(_as_str_list(adv.get("package")))
            packages.update(_as_str_list(adv.get("packages")))

            sev = _normalize_severity(adv.get("severity") or adv.get("max_severity"))
            rank = SEVERITY_RANK.get(sev, 0)
            if rank > max_rank:
                max_rank = rank
                max_sev = sev

            summary = adv.get("summary")
            if isinstance(summary, str) and summary.strip() and summary.strip() not in summaries:
                summaries.append(summary.strip())

            for note_key in ("private_notes", "internal_notes"):
                for note in _as_str_list(adv.get(note_key)):
                    if note not in private_notes:
                        private_notes.append(note)
            for url_key in ("internal_url", "internal_urls"):
                for url in _as_str_list(adv.get(url_key)):
                    if url not in internal_urls:
                        internal_urls.append(url)

        sorted_aliases = sorted(all_aliases, key=_canonical_id_sort_key)
        canonical_id = sorted_aliases[0] if sorted_aliases else "UNKNOWN"
        row: dict[str, Any] = {
            "id": canonical_id,
            "aliases": sorted_aliases,
            "max_severity": max_sev,
            "ecosystems": sorted(ecosystems),
            "environments": sorted(environments),
            "files": sorted(files),
            "scanners": sorted(scanners),
            "packages": sorted(packages),
            "raw_count": len(indices),
            "summary": summaries[0] if summaries else "",
        }
        if private_notes:
            row["private_notes"] = private_notes
        if internal_urls:
            row["internal_urls"] = internal_urls
        merged_rows.append(row)

    merged_rows.sort(key=lambda r: (-SEVERITY_RANK.get(str(r["max_severity"]), 0), str(r["id"])))
    return merged_rows


def _classify_expiry(
    expires: date | None,
    now_date: date,
    window_days: int,
) -> tuple[int | None, Literal["expired", "expiring_soon", "active", "no_expiry"]]:
    if expires is None:
        return None, "no_expiry"
    remaining = (expires - now_date).days
    if remaining < 0:
        return remaining, "expired"
    if remaining <= window_days:
        return remaining, "expiring_soon"
    return remaining, "active"


def _load_toml(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, None
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return None, f"Failed to parse {path.name}: {exc}"
    if not isinstance(data, dict):
        return None, f"Unexpected root type in {path.name}"
    return data, None


def _load_yaml(path: Path) -> tuple[Any, str | None]:
    if not path.is_file():
        return None, None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return None, f"Failed to parse {path.name}: {exc}"
    return data, None


def _load_json(path: Path) -> tuple[Any, str | None]:
    if not path.is_file():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Failed to parse {path.name}: {exc}"
    return data, None


def collect_exceptions(
    repo_root: Path,
    *,
    now: datetime,
    expiry_window_days: int,
) -> tuple[list[ExpiringException], dict[str, list[str]]]:
    """Parse repository exception files and classify expiry state."""
    exceptions: list[ExpiringException] = []
    errors: dict[str, list[str]] = {eco: [] for eco in ECOSYSTEM_ORDER}
    now_date = now.date()

    # 1. requirements/audit-exceptions.toml (python / pip-audit)
    audit_path = repo_root / "requirements" / "audit-exceptions.toml"
    audit_data, audit_err = _load_toml(audit_path)
    if audit_err:
        errors["python"].append(audit_err)
    elif audit_data is not None:
        raw_items = audit_data.get("exception", [])
        if isinstance(raw_items, list):
            for entry in raw_items:
                if not isinstance(entry, dict):
                    continue
                exp_date = _parse_iso_date(entry.get("expires"))
                remaining, state = _classify_expiry(exp_date, now_date, expiry_window_days)
                reason = str(entry.get("reason", "")).strip()
                review_match = REVIEWED_DATE_RE.search(reason)
                raw_locks = entry.get("locks", [])
                locks = tuple(str(x) for x in raw_locks if isinstance(x, str)) if isinstance(raw_locks, list) else ()
                exceptions.append(
                    ExpiringException(
                        ecosystem="python",
                        scanner="pip-audit",
                        source_file="requirements/audit-exceptions.toml",
                        advisory_id=str(entry.get("id", "UNKNOWN")),
                        package=str(entry["package"]) if entry.get("package") else None,
                        version=str(entry["version"]) if entry.get("version") else None,
                        expires=exp_date.isoformat() if exp_date else None,
                        review_date=review_match.group(1) if review_match else None,
                        days_remaining=remaining,
                        status=state,
                        reason=reason,
                        locks=locks,
                    )
                )

    # 2. requirements/osv-scanner.toml (python) & frontend/osv-scanner.toml (frontend)
    osv_targets: tuple[tuple[str, str], ...] = (
        ("python", "requirements/osv-scanner.toml"),
        ("frontend", "frontend/osv-scanner.toml"),
    )
    for ecosystem, rel_path in osv_targets:
        osv_data, osv_err = _load_toml(repo_root / rel_path)
        if osv_err:
            errors[ecosystem].append(osv_err)
            continue
        if osv_data is None:
            continue
        ignored = osv_data.get("IgnoredVulns", [])
        if isinstance(ignored, list):
            for entry in ignored:
                if not isinstance(entry, dict):
                    continue
                exp_date = _parse_iso_date(entry.get("ignoreUntil") or entry.get("expires"))
                remaining, state = _classify_expiry(exp_date, now_date, expiry_window_days)
                reason = str(entry.get("reason", "")).strip()
                review_match = REVIEWED_DATE_RE.search(reason)
                exceptions.append(
                    ExpiringException(
                        ecosystem=ecosystem,
                        scanner="osv-scanner",
                        source_file=rel_path,
                        advisory_id=str(entry.get("id", "UNKNOWN")),
                        package=None,
                        version=None,
                        expires=exp_date.isoformat() if exp_date else None,
                        review_date=review_match.group(1) if review_match else None,
                        days_remaining=remaining,
                        status=state,
                        reason=reason,
                    )
                )

    # 3. .grype.yaml (container-images / grype)
    grype_path = repo_root / ".grype.yaml"
    grype_data, grype_err = _load_yaml(grype_path)
    if grype_err:
        errors["container-images"].append(grype_err)
    elif isinstance(grype_data, dict):
        ignore_list = grype_data.get("ignore", [])
        if isinstance(ignore_list, list):
            for entry in ignore_list:
                if not isinstance(entry, dict):
                    continue
                pkg_raw = entry.get("package")
                pkg_name: str | None = None
                pkg_ver: str | None = None
                if isinstance(pkg_raw, dict):
                    pkg_name = str(pkg_raw["name"]) if pkg_raw.get("name") else None
                    pkg_ver = str(pkg_raw["version"]) if pkg_raw.get("version") else None
                exp_raw = entry.get("expires") or entry.get("ignoreUntil") or entry.get("review_by")
                exp_date = _parse_iso_date(exp_raw)
                remaining, state = _classify_expiry(exp_date, now_date, expiry_window_days)
                reason = str(entry.get("reason", "")).strip()
                review_match = REVIEWED_DATE_RE.search(reason)
                exceptions.append(
                    ExpiringException(
                        ecosystem="container-images",
                        scanner="grype",
                        source_file=".grype.yaml",
                        advisory_id=str(entry.get("vulnerability", "UNKNOWN")),
                        package=pkg_name,
                        version=pkg_ver,
                        expires=exp_date.isoformat() if exp_date else None,
                        review_date=review_match.group(1) if review_match else None,
                        days_remaining=remaining,
                        status=state,
                        reason=reason,
                    )
                )

    return exceptions, errors


def _load_snapshot_file(path: Path | None, label: str) -> tuple[Any, str | None]:
    if path is None:
        return None, None
    if not path.is_file():
        return None, f"{label} snapshot not found: {path}"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Failed to read {label} snapshot ({path.name}): {exc}"
    return data, None


def _compute_ecosystem_status(
    *,
    last_success_at: str | None,
    freshness_sla_days: int,
    findings_count: int | None,
    collection_errors: list[str],
    now: datetime,
) -> EcosystemStatus:
    if collection_errors:
        return STATUS_COLLECTION_FAILED
    if not last_success_at:
        return STATUS_NO_RESULTS
    parsed = _parse_iso_datetime(last_success_at)
    if parsed is None:
        return STATUS_COLLECTION_FAILED
    age_seconds = (now - parsed).total_seconds()
    if age_seconds > freshness_sla_days * 86400:
        return STATUS_STALE
    if findings_count is not None and findings_count > 0:
        return STATUS_PASSED_WITH_FINDINGS
    return STATUS_PASSED_CLEAN if findings_count is not None else STATUS_RAN


def _inspect_dependabot(repo_root: Path) -> tuple[list[dict[str, Any]], str | None]:
    dep_path = repo_root / ".github" / "dependabot.yml"
    data, err = _load_yaml(dep_path)
    if err:
        return [], err
    if not isinstance(data, dict):
        return [], None
    updates = data.get("updates", [])
    if not isinstance(updates, list):
        return [], "Unexpected updates section in dependabot.yml"
    return [u for u in updates if isinstance(u, dict)], None


def _inspect_python(
    repo_root: Path,
    dependabot_updates: list[dict[str, Any]],
) -> tuple[list[str], list[str], list[str]]:
    sources: list[str] = []
    gaps: list[str] = []
    errors: list[str] = []

    missing_locks: list[str] = []
    for lock in PYTHON_LOCKS:
        rel = f"requirements/{lock}"
        if (repo_root / rel).is_file():
            sources.append(rel)
        else:
            missing_locks.append(rel)
    if missing_locks:
        gaps.append(f"Missing Python lock files: {', '.join(missing_locks)}")

    for rel in (
        "requirements/audit-exceptions.toml",
        "requirements/osv-scanner.toml",
        ".github/workflows/python-locks-maintenance.yml",
        ".github/workflows/dependency-graph.yml",
    ):
        if (repo_root / rel).is_file():
            sources.append(rel)
        else:
            gaps.append(f"Missing {rel}")

    dep_graph_exc_path = repo_root / "requirements" / "dependency-graph-exceptions.toml"
    dep_graph_data, dep_graph_err = _load_toml(dep_graph_exc_path)
    if dep_graph_err:
        errors.append(dep_graph_err)
    elif dep_graph_data is not None:
        sources.append("requirements/dependency-graph-exceptions.toml")
        exc_list = dep_graph_data.get("exception", [])
        if isinstance(exc_list, list) and exc_list:
            names = [str(e.get("package", "?")) for e in exc_list if isinstance(e, dict)]
            gaps.append(
                f"GitHub dependency graph exceptions ({len(names)}): {', '.join(names)} "
                "(multi-version locks; audited by pip-audit)"
            )

    if not any(u.get("package-ecosystem") in {"pip", "uv"} for u in dependabot_updates):
        gaps.append(
            "Dependabot does not manage Python locks; updates rely on quarterly "
            "python-locks-maintenance.yml / make lock"
        )

    return sources, gaps, errors


def _inspect_frontend(
    repo_root: Path,
    dependabot_updates: list[dict[str, Any]],
) -> tuple[list[str], list[str], list[str]]:
    sources: list[str] = []
    gaps: list[str] = []
    errors: list[str] = []

    for rel in ("frontend/package-lock.json", "frontend/osv-scanner.toml"):
        if (repo_root / rel).is_file():
            sources.append(rel)
        else:
            gaps.append(f"Missing {rel}")

    has_npm = any(
        u.get("package-ecosystem") == "npm" and str(u.get("directory", "")).rstrip("/") == "/frontend"
        for u in dependabot_updates
    )
    if (repo_root / ".github" / "dependabot.yml").is_file():
        sources.append(".github/dependabot.yml")
    if not has_npm:
        gaps.append("No weekly Dependabot npm entry for /frontend")

    return sources, gaps, errors


def _inspect_container_images(
    repo_root: Path,
    dependabot_updates: list[dict[str, Any]],
    grype_exceptions: list[ExpiringException],
) -> tuple[list[str], list[str], list[str]]:
    sources: list[str] = []
    gaps: list[str] = []
    errors: list[str] = []

    compose_files: list[Path] = []
    root_compose = repo_root / "compose.yaml"
    if root_compose.is_file():
        compose_files.append(root_compose)
    docker_dir = repo_root / "docker"
    if docker_dir.is_dir():
        compose_files.extend(sorted(docker_dir.glob("*/compose.yaml")))

    dependabot_compose_dirs = {
        str(u.get("directory", "")).rstrip("/") or "/"
        for u in dependabot_updates
        if u.get("package-ecosystem") == "docker-compose"
    }

    for cfile in compose_files:
        rel = cfile.relative_to(repo_root).as_posix()
        sources.append(rel)
        data, err = _load_yaml(cfile)
        if err:
            errors.append(err)
            continue
        dir_key = "/" if cfile.parent == repo_root else "/" + cfile.parent.relative_to(repo_root).as_posix()
        if dir_key not in dependabot_compose_dirs:
            gaps.append(f"Compose directory {dir_key} missing from .github/dependabot.yml")
        if isinstance(data, dict):
            services = data.get("services", {})
            if isinstance(services, dict):
                for svc_name, svc in services.items():
                    if not isinstance(svc, dict):
                        continue
                    image = svc.get("image")
                    if isinstance(image, str) and image.strip() and not SHA256_IMAGE_RE.search(image.strip()):
                        gaps.append(f"Unpinned image in {rel} ({svc_name}): {image.strip()}")

    for rel in (".grype.yaml", ".github/workflows/third-party-image-scans.yml"):
        if (repo_root / rel).is_file():
            sources.append(rel)
        else:
            gaps.append(f"Missing {rel}")

    no_expiry = [e for e in grype_exceptions if e.status == "no_expiry"]
    if no_expiry:
        gaps.append(
            f"{len(no_expiry)} .grype.yaml ignore rule(s) have no expiry date "
            "(version-pinned only; review on base image bump)"
        )

    return sources, gaps, errors


def _inspect_github_actions(
    repo_root: Path,
    dependabot_updates: list[dict[str, Any]],
) -> tuple[list[str], list[str], list[str]]:
    sources: list[str] = []
    gaps: list[str] = []
    errors: list[str] = []

    wf_dir = repo_root / ".github" / "workflows"
    wf_files = sorted(wf_dir.glob("*.yml")) if wf_dir.is_dir() else []
    if not wf_files:
        gaps.append("No .github/workflows/*.yml files found")
    for wf in wf_files:
        rel = wf.relative_to(repo_root).as_posix()
        sources.append(rel)
        data, err = _load_yaml(wf)
        if err:
            errors.append(err)
            continue
        if not isinstance(data, dict):
            continue
        jobs = data.get("jobs", {})
        if not isinstance(jobs, dict):
            continue
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if not isinstance(uses, str) or not uses.strip():
                    continue
                uses_val = uses.strip()
                if uses_val.startswith("./"):
                    continue
                _, sep, ref = uses_val.rpartition("@")
                if not sep or not SHA40_RE.fullmatch(ref):
                    gaps.append(f"Unpinned action in {rel} ({job_name}): {uses_val}")

    has_actions_dep = any(u.get("package-ecosystem") == "github-actions" for u in dependabot_updates)
    if (repo_root / ".github" / "dependabot.yml").is_file():
        sources.append(".github/dependabot.yml")
    if not has_actions_dep:
        gaps.append("No weekly Dependabot github-actions entry in .github/dependabot.yml")

    return sources, gaps, errors


def _inspect_nlp_models(repo_root: Path) -> tuple[list[str], list[str], list[str]]:
    sources: list[str] = []
    gaps: list[str] = []
    errors: list[str] = []

    manifest_rel = "requirements/nlp-models.toml"
    manifest_data, err = _load_toml(repo_root / manifest_rel)
    if err:
        errors.append(err)
    elif manifest_data is None:
        gaps.append(f"Missing {manifest_rel}")
    else:
        sources.append(manifest_rel)
        models = manifest_data.get("models", [])
        if isinstance(models, list):
            for model in models:
                if not isinstance(model, dict):
                    continue
                model_id = str(model.get("id", "unknown"))
                rev = str(model.get("approved_revision", "")).strip()
                hashes = model.get("expected_sha256", {})
                if not rev:
                    gaps.append(f"NLP model {model_id}: unpinned approved_revision")
                if not isinstance(hashes, dict) or not hashes:
                    gaps.append(f"NLP model {model_id}: missing expected_sha256 hashes")
                if model.get("enabled_by_default") is False:
                    gaps.append(f"NLP model {model_id}: optional/disabled by default")

    wf_rel = ".github/workflows/nlp-models-check.yml"
    if (repo_root / wf_rel).is_file():
        sources.append(wf_rel)
    else:
        gaps.append(f"Missing {wf_rel}")

    return sources, gaps, errors


def _inspect_cti_corpora(
    repo_root: Path,
    *,
    audience: Audience,
) -> tuple[list[str], list[str], list[str], dict[str, Any] | None]:
    sources: list[str] = []
    gaps: list[str] = []
    errors: list[str] = []
    maintainer_details: dict[str, Any] = {}

    manifest_paths: list[Path] = []
    default_manifest = repo_root / "pipeline" / "data" / "attack_manifest.json"
    if default_manifest.is_file():
        manifest_paths.append(default_manifest)
    attack_dir = repo_root / "pipeline" / "data" / "attack"
    if attack_dir.is_dir():
        manifest_paths.extend(sorted(attack_dir.glob("*/attack_manifest.json")))

    if not manifest_paths:
        gaps.append("No ATT&CK manifests found")
    for mpath in manifest_paths:
        rel = mpath.relative_to(repo_root).as_posix()
        sources.append(rel)
        mdata, merr = _load_json(mpath)
        if merr:
            errors.append(merr)
            continue
        if not isinstance(mdata, dict):
            errors.append(f"Unexpected root type in {rel}")
            continue
        exc_map = mdata.get("exceptions", {})
        if isinstance(exc_map, dict):
            for key, note in exc_map.items():
                key_str = str(key)
                if "capec" in key_str.lower():
                    gaps.append(f"Unversioned CAPEC entries in {rel}: {key_str}")
                else:
                    gaps.append(f"Manifest exception in {rel}: {key_str} ({str(note)[:100]})")

    corpora_rel = "detection_corpora.yaml"
    corpora_data, corpora_err = _load_yaml(repo_root / corpora_rel)
    if corpora_err:
        errors.append(corpora_err)
    elif corpora_data is None:
        gaps.append(f"Missing {corpora_rel}")
    else:
        sources.append(corpora_rel)
        if isinstance(corpora_data, dict):
            entries = corpora_data.get("corpora", [])
            private_names: list[str] = []
            disabled_names: list[str] = []
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    name = str(entry.get("name", "unknown"))
                    if entry.get("private") is True:
                        private_names.append(name)
                    elif entry.get("enabled") is False:
                        disabled_names.append(name)
            if disabled_names:
                gaps.append(
                    f"Disabled/opt-in public corpora ({len(disabled_names)}): {', '.join(disabled_names)}"
                )
            if private_names:
                gaps.append(f"Private corpora excluded from public summary ({len(private_names)})")
                if audience == "maintainer":
                    maintainer_details["private_corpora"] = private_names

    wf_rel = ".github/workflows/cti-corpora-integrity.yml"
    if (repo_root / wf_rel).is_file():
        sources.append(wf_rel)
    else:
        gaps.append(f"Missing {wf_rel}")

    return sources, gaps, errors, (maintainer_details if maintainer_details else None)


def _extract_pending_updates(raw_entry: Mapping[str, Any]) -> tuple[int | None, list[dict[str, Any]] | None]:
    pending = raw_entry.get("pending_updates")
    if isinstance(pending, bool):
        return None, None
    if isinstance(pending, int):
        return max(pending, 0), None
    if isinstance(pending, list):
        items = [item for item in pending if isinstance(item, dict)]
        return len(items), items
    return None, None


def build_dashboard(
    repo_root: Path,
    *,
    audience: Audience = "public",
    role: str | None = None,
    scopes: Collection[str] = (),
    offline: bool = False,
    github_snapshot_path: Path | None = None,
    advisories_snapshot_path: Path | None = None,
    expiry_window_days: int = 30,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build the consolidated dependency check dashboard payload (100% offline)."""
    if audience == "maintainer" and not authorize_maintainer_access(role, scopes):
        raise AccessDeniedError(
            "Maintainer audience requires an authorized role (maintainer/admin) "
            f"and the '{REQUIRED_MAINTAINER_SCOPE}' scope."
        )

    eval_now = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    is_offline, offline_reason = _detect_offline(offline)
    collection_errors: list[str] = []

    # Load optional offline snapshots (errors never silently become clean).
    gh_snapshot, gh_err = _load_snapshot_file(github_snapshot_path, "github")
    if gh_err:
        collection_errors.append(gh_err)
    elif gh_snapshot is not None and not isinstance(gh_snapshot, dict):
        collection_errors.append("github snapshot root must be a JSON object")
        gh_snapshot = None

    adv_snapshot, adv_err = _load_snapshot_file(advisories_snapshot_path, "advisories")
    raw_advisories: list[dict[str, Any]] = []
    adv_snapshot_error: str | None = None
    if adv_err:
        collection_errors.append(adv_err)
        adv_snapshot_error = adv_err
    elif isinstance(adv_snapshot, list):
        raw_advisories = [a for a in adv_snapshot if isinstance(a, dict)]
    elif isinstance(adv_snapshot, dict):
        if adv_snapshot.get("error"):
            adv_snapshot_error = str(adv_snapshot["error"])
            collection_errors.append(f"advisories snapshot reported error: {adv_snapshot_error}")
        items = adv_snapshot.get("advisories", [])
        if isinstance(items, list):
            raw_advisories = [a for a in items if isinstance(a, dict)]
        else:
            adv_snapshot_error = "advisories snapshot 'advisories' field must be a list"
            collection_errors.append(adv_snapshot_error)
    elif adv_snapshot is not None:
        adv_snapshot_error = "advisories snapshot root must be a JSON list or object"
        collection_errors.append(adv_snapshot_error)

    dedup_advisories = deduplicate_advisories(raw_advisories)

    # Parse repo exception files.
    all_exceptions, exc_errors = collect_exceptions(
        repo_root,
        now=eval_now,
        expiry_window_days=expiry_window_days,
    )
    exc_by_eco: dict[str, list[ExpiringException]] = {eco: [] for eco in ECOSYSTEM_ORDER}
    for exc in all_exceptions:
        exc_by_eco.setdefault(exc.ecosystem, []).append(exc)

    dependabot_updates, dep_err = _inspect_dependabot(repo_root)

    gh_ecosystems: dict[str, Any] = {}
    if isinstance(gh_snapshot, dict):
        raw_ecos = gh_snapshot.get("ecosystems", {})
        if isinstance(raw_ecos, dict):
            gh_ecosystems = raw_ecos
        if gh_snapshot.get("error"):
            collection_errors.append(f"github snapshot reported error: {gh_snapshot['error']}")

    ecosystem_summaries: list[EcosystemSummary] = []
    for eco in ECOSYSTEM_ORDER:
        eco_errors = list(exc_errors.get(eco, []))
        if gh_err:
            eco_errors.append(gh_err)
        if adv_snapshot_error:
            eco_errors.append(adv_snapshot_error)
        if eco in {"frontend", "container-images", "github-actions"} and dep_err:
            eco_errors.append(dep_err)

        maintainer_details: dict[str, Any] | None = None
        secondary_sla: int | None = None
        refresh_cadence = "weekly"

        if eco == "python":
            sources, gaps, insp_err = _inspect_python(repo_root, dependabot_updates)
            secondary_sla = QUARTERLY_LOCK_SLA_DAYS
            refresh_cadence = "weekly audit / quarterly lock maintenance"
        elif eco == "frontend":
            sources, gaps, insp_err = _inspect_frontend(repo_root, dependabot_updates)
        elif eco == "container-images":
            sources, gaps, insp_err = _inspect_container_images(
                repo_root,
                dependabot_updates,
                exc_by_eco.get("container-images", []),
            )
        elif eco == "github-actions":
            sources, gaps, insp_err = _inspect_github_actions(repo_root, dependabot_updates)
        elif eco == "nlp-models":
            sources, gaps, insp_err = _inspect_nlp_models(repo_root)
        else:
            sources, gaps, insp_err, maintainer_details = _inspect_cti_corpora(
                repo_root,
                audience=audience,
            )
        eco_errors.extend(insp_err)

        snap_entry_raw = gh_ecosystems.get(eco)
        snap_entry: dict[str, Any] = snap_entry_raw if isinstance(snap_entry_raw, dict) else {}
        if snap_entry.get("error"):
            eco_errors.append(str(snap_entry["error"]))
        if snap_entry.get("status") == STATUS_COLLECTION_FAILED and not snap_entry.get("error"):
            eco_errors.append(f"{eco} snapshot reported collection_failed")

        sla_days = DEFAULT_SLA_DAYS[eco]
        raw_sla = snap_entry.get("freshness_sla_days")
        if isinstance(raw_sla, int) and not isinstance(raw_sla, bool) and raw_sla > 0:
            sla_days = raw_sla

        last_success_raw = snap_entry.get("last_success_at")
        last_success_at = str(last_success_raw).strip() if isinstance(last_success_raw, str) else None
        if last_success_at == "":
            last_success_at = None
        if not last_success_at:
            gaps.append(f"No last_success_at workflow snapshot recorded for {eco}")

        rev_raw = snap_entry.get("analyzed_revision")
        analyzed_revision = str(rev_raw).strip() if isinstance(rev_raw, str) and rev_raw.strip() else None

        raw_url = snap_entry.get("run_url")
        run_url = raw_url if isinstance(raw_url, str) and RUN_URL_RE.fullmatch(raw_url) else None

        matched_advs = [a for a in dedup_advisories if eco in a["ecosystems"]]
        explicit_findings = snap_entry.get("findings_count")
        findings_count: int | None
        if isinstance(explicit_findings, int) and not isinstance(explicit_findings, bool):
            findings_count = max(explicit_findings, len(matched_advs))
        elif matched_advs:
            findings_count = len(matched_advs)
        elif last_success_at and snap_entry.get("findings_reported") is not False:
            findings_count = 0
        else:
            findings_count = None

        pending_count, pending_items = _extract_pending_updates(snap_entry)

        if audience == "maintainer":
            m_extra: dict[str, Any] = dict(maintainer_details or {})
            for key in ("maintainer_notes", "private_notes", "internal_notes", "internal_urls"):
                if key in snap_entry and snap_entry[key]:
                    m_extra[key] = snap_entry[key]
            maintainer_details = m_extra or None
        else:
            maintainer_details = None

        eco_expiring = [
            e.to_dict()
            for e in exc_by_eco.get(eco, [])
            if e.status in {"expired", "expiring_soon"}
        ]

        status = _compute_ecosystem_status(
            last_success_at=last_success_at,
            freshness_sla_days=sla_days,
            findings_count=findings_count,
            collection_errors=eco_errors,
            now=eval_now,
        )

        ecosystem_summaries.append(
            EcosystemSummary(
                ecosystem=eco,
                status=status,
                last_success_at=last_success_at,
                analyzed_revision=analyzed_revision,
                freshness_sla_days=sla_days,
                refresh_cadence=refresh_cadence,
                findings_count=findings_count,
                pending_updates=pending_count,
                pending_update_items=pending_items,
                coverage_gaps=gaps,
                expiring_exceptions=eco_expiring,
                sources=sources,
                collection_errors=eco_errors,
                secondary_sla_days=secondary_sla,
                run_url=run_url,
                maintainer_details=maintainer_details,
            )
        )

    flagged_exceptions = [
        e.to_dict()
        for e in all_exceptions
        if e.status in {"expired", "expiring_soon"}
    ]

    status_counts: dict[str, int] = {
        STATUS_PASSED_CLEAN: 0,
        STATUS_PASSED_WITH_FINDINGS: 0,
        STATUS_RAN: 0,
        STATUS_STALE: 0,
        STATUS_COLLECTION_FAILED: 0,
        STATUS_NO_RESULTS: 0,
    }
    for summary in ecosystem_summaries:
        status_counts[summary.status] += 1

    payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": eval_now.isoformat(),
        "audience": audience,
        "offline": is_offline,
        "offline_reason": offline_reason,
        "expiry_window_days": expiry_window_days,
        "status_counts": status_counts,
        "ecosystems": [s.to_dict() for s in ecosystem_summaries],
        "advisories": dedup_advisories,
        "advisory_counts": {
            "raw_total": len(raw_advisories),
            "deduplicated_total": len(dedup_advisories),
        },
        "exceptions": [e.to_dict() for e in all_exceptions],
        "expiring_exceptions": flagged_exceptions,
        "collection_errors": collection_errors,
    }
    sanitized = sanitize_payload(payload, audience=audience)
    assert isinstance(sanitized, dict)
    return sanitized


def format_markdown(dashboard: dict[str, Any]) -> str:
    """Render the dashboard payload as a concise Markdown summary."""
    lines: list[str] = [
        "## Dependency Check Dashboard",
        "",
        (
            f"- Generated at: `{dashboard['generated_at']}` | "
            f"Audience: `{dashboard['audience']}` | "
            f"Expiry window: `{dashboard['expiry_window_days']}` days"
        ),
    ]
    if dashboard.get("offline"):
        lines.append(f"- Mode: offline ({dashboard.get('offline_reason') or 'offline'})")
    lines.append("")

    counts = dashboard.get("status_counts", {})
    lines.append(
        "Status totals: "
        + ", ".join(
            f"`{state}`={counts.get(state, 0)}"
            for state in (
                STATUS_PASSED_CLEAN,
                STATUS_PASSED_WITH_FINDINGS,
                STATUS_RAN,
                STATUS_STALE,
                STATUS_COLLECTION_FAILED,
                STATUS_NO_RESULTS,
            )
        )
    )
    lines.extend(
        [
            "",
            "| Ecosystem | Status | Last success | Revision | Check | SLA (d) | Findings | Pending updates "
            "| Expiring exc. | Gaps |",
            "|---|---|---|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    for eco in dashboard.get("ecosystems", []):
        last_ok = f"`{eco['last_success_at']}`" if eco.get("last_success_at") else "none"
        findings = str(eco["findings_count"]) if eco.get("findings_count") is not None else "n/a"
        revision = f"`{eco['analyzed_revision'][:12]}`" if eco.get("analyzed_revision") else "none"
        check = f"[run]({eco['run_url']})" if eco.get("run_url") else "none"
        pending = str(eco["pending_updates"]) if eco.get("pending_updates") is not None else "n/a"
        exp_cnt = len(eco.get("expiring_exceptions", []))
        gap_cnt = len(eco.get("coverage_gaps", []))
        lines.append(
            f"| `{eco['ecosystem']}` | `{eco['status']}` | {last_ok} | {revision} | {check} | "
            f"{eco['freshness_sla_days']} | {findings} | {pending} | {exp_cnt} | {gap_cnt} |"
        )

    expiring = dashboard.get("expiring_exceptions", [])
    lines.extend(["", f"### Expiring / expired exceptions ({len(expiring)})", ""])
    if not expiring:
        lines.append("None within the configured window.")
    else:
        lines.extend(
            [
                "| Ecosystem | Advisory | Scanner | File | Expires | Days left | Status |",
                "|---|---|---|---|---|---:|---|",
            ]
        )
        for exc in expiring:
            lines.append(
                f"| `{exc['ecosystem']}` | `{exc['advisory_id']}` | `{exc['scanner']}` | "
                f"`{exc['source_file']}` | `{exc['expires']}` | {exc['days_remaining']} | `{exc['status']}` |"
            )

    advisories = dashboard.get("advisories", [])
    if advisories:
        adv_counts = dashboard.get("advisory_counts", {})
        lines.extend(
            [
                "",
                (
                    f"### Deduplicated advisories "
                    f"({adv_counts.get('deduplicated_total', len(advisories))} unique "
                    f"from {adv_counts.get('raw_total', len(advisories))} raw)"
                ),
                "",
                "| ID | Max severity | Ecosystems | Environments | Files | Scanners |",
                "|---|---|---|---|---|---|",
            ]
        )
        for adv in advisories:
            lines.append(
                f"| `{adv['id']}` | `{adv['max_severity']}` | "
                f"{', '.join(adv['ecosystems']) or 'n/a'} | "
                f"{', '.join(adv['environments']) or 'n/a'} | "
                f"{', '.join(adv['files']) or 'n/a'} | "
                f"{', '.join(adv['scanners']) or 'n/a'} |"
            )

    lines.extend(["", "### Coverage gaps", ""])
    any_gap = False
    for eco in dashboard.get("ecosystems", []):
        gaps = eco.get("coverage_gaps", [])
        if not gaps:
            continue
        any_gap = True
        lines.append(f"- **`{eco['ecosystem']}`** ({len(gaps)}):")
        for gap in gaps:
            lines.append(f"  - {gap}")
    if not any_gap:
        lines.append("None detected.")

    col_errors = list(dashboard.get("collection_errors", []))
    for eco in dashboard.get("ecosystems", []):
        col_errors += [f"`{eco['ecosystem']}`: {err}" for err in eco.get("collection_errors", [])
                       if err not in col_errors]
    if col_errors:
        lines.extend(["", "### Collection errors", ""])
        for err in col_errors:
            lines.append(f"- {err}")

    return redact_secrets("\n".join(lines) + "\n")


def _write_summary(summary_path: Path | None, markdown: str) -> None:
    if summary_path is None:
        return
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(markdown)
        if not markdown.endswith("\n"):
            fh.write("\n")


def _parse_scopes(raw_values: list[str] | None) -> list[str]:
    scopes: list[str] = []
    for raw in raw_values or []:
        for part in raw.split(","):
            item = part.strip()
            if item:
                scopes.append(item)
    return scopes


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Consolidate dependency check coverage, freshness, exceptions, and advisories (#1468)."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    build_p = sub.add_parser("build", help="Build the consolidated dependency dashboard (offline-first).")
    build_p.add_argument("--repo-root", type=Path, default=REPO_ROOT, help="Repository root directory.")
    build_p.add_argument("--offline", action="store_true", help="Explicitly record offline mode.")
    build_p.add_argument(
        "--audience",
        choices=("public", "maintainer"),
        default="public",
        help="Output audience (default: public; maintainer requires --role and --scopes).",
    )
    build_p.add_argument("--role", default=None, help="Caller role for maintainer access authorization.")
    build_p.add_argument(
        "--scopes",
        action="append",
        default=[],
        help="Comma-separated authorization scopes (maintainer requires security:read).",
    )
    build_p.add_argument("--github-snapshot", type=Path, default=None, help="Optional workflow snapshot JSON.")
    build_p.add_argument("--advisories-snapshot", type=Path, default=None, help="Optional advisories JSON.")
    build_p.add_argument(
        "--expiry-window-days",
        type=int,
        default=30,
        help="Flag exceptions expiring within this many days (default: 30).",
    )
    build_p.add_argument("--now", default=None, help="Override evaluation timestamp (ISO-8601 date/datetime).")
    build_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")
    build_p.add_argument("--markdown", action="store_true", help="Emit Markdown output.")
    build_p.add_argument("--summary-out", type=Path, default=None, help="Append Markdown summary to file.")
    build_p.add_argument(
        "--fail-on-collection-error",
        action="store_true",
        help="Exit 1 if any collection error occurred.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    eval_now: datetime | None = None
    if args.now is not None:
        eval_now = _parse_iso_datetime(args.now)
        if eval_now is None:
            print(f"ERROR: invalid --now timestamp: {args.now!r}", file=sys.stderr)
            return 2

    if args.expiry_window_days < 0:
        print("ERROR: --expiry-window-days must be non-negative", file=sys.stderr)
        return 2

    scopes = _parse_scopes(args.scopes)
    try:
        dashboard = build_dashboard(
            args.repo_root,
            audience=args.audience,
            role=args.role,
            scopes=scopes,
            offline=args.offline,
            github_snapshot_path=args.github_snapshot,
            advisories_snapshot_path=args.advisories_snapshot,
            expiry_window_days=args.expiry_window_days,
            now=eval_now,
        )
    except AccessDeniedError as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return 1

    markdown = format_markdown(dashboard)
    _write_summary(args.summary_out, markdown)

    if args.as_json:
        print(redact_secrets(json.dumps(dashboard, indent=2)))
    elif args.markdown:
        print(markdown, end="")
    else:
        for eco in dashboard["ecosystems"]:
            print(
                f"{eco['ecosystem']}: status={eco['status']} "
                f"last_success={eco['last_success_at'] or 'none'} "
                f"gaps={len(eco['coverage_gaps'])} "
                f"expiring={len(eco['expiring_exceptions'])}"
            )

    has_collection_error = bool(dashboard["collection_errors"]) or any(
        eco["status"] == STATUS_COLLECTION_FAILED for eco in dashboard["ecosystems"]
    )
    if args.fail_on_collection_error and has_collection_error:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
