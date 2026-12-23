"""Provenance, version tracking, integrity verification, and offline rollback for CTI corpora (#1467).

Cleanly separates two distinct data families:
  1. **MITRE ATT&CK release tracks** committed under `pipeline/data/` (default) and
     `pipeline/data/attack/<version>/`, each governed by `attack_manifest.json`.
  2. **Detection-rule corpora** (Sigma, YARA, Suricata) declared in
     `detection_corpora.yaml` and optional gitignored `detection_corpora.local.yaml`.

Read-only inventory and ATT&CK verification work with only PyYAML installed (so the
lightweight CI workflow runs from `requirements/requirements-docs.lock.txt`). Networked
update checks, archive staging validation, and rollback reuse CTIParsor's existing
registry, sync, and SSRF helpers.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

from pipeline import attack_data

OFFLINE_ENV_VARS: tuple[str, ...] = (
    "CTIPARSOR_OFFLINE",
    "HF_HUB_OFFLINE",
    "TRANSFORMERS_OFFLINE",
)
REBUILD_COMMAND = "python scripts/build_detection_index.py"
SYNC_MANIFEST_NAME = ".sync.json"
SNAPSHOT_MANIFEST_NAME = "snapshot.json"
SNAPSHOT_ARCHIVE_NAME = "corpus.tar.gz"
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_SOURCE_KEYS = ("git", "tarball")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_CHUNK = 1 << 20
_CHECK_TIMEOUT = 15
_USER_AGENT = "cti-to-stix/1.0 (detection corpus provenance check)"


# ---------------------------------------------------------------------------
# Environment & filesystem helpers
# ---------------------------------------------------------------------------

def is_offline_env() -> bool:
    """Return True when any offline environment flag is set to a truthy value."""
    for name in OFFLINE_ENV_VARS:
        raw = os.getenv(name, "").strip().lower()
        if raw in _TRUTHY:
            return True
    return False


def _is_safe_name(name: str) -> bool:
    """Reject empty names, separators, NUL bytes, and traversal segments."""
    if not name or "\x00" in name or "/" in name or "\\" in name or ".." in name:
        return False
    return _SAFE_NAME_RE.fullmatch(name) is not None


def _sha256_file(path: Path) -> str | None:
    """Compute hex SHA-256 of `path`, or None if missing/unreadable."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(_CHUNK), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _hashes_file(path: Path) -> tuple[str, str]:
    """Return `(sha256_hex, md5_hex)` for `path` (md5 is integrity-only, FIPS-safe)."""
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


def _strip_credentials(url: str | None) -> str | None:
    """Strip any `user:pass@` component from a URL string."""
    if not url:
        return None
    try:
        from pipeline.detection.sync import _without_credentials

        cleaned = _without_credentials(url)
    except ModuleNotFoundError:
        parts = urlsplit(url.strip())
        cleaned = urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))
    return cleaned or None


def _resolve_corpus_path(raw_path: str, repo_root: Path | None) -> Path:
    """Resolve a corpus path against `repo_root` when relative and `repo_root` is given."""
    p = Path(raw_path)
    if p.is_absolute() or repo_root is None:
        return p
    return repo_root / p


def _relative_posix(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_contained(candidate: Path, base: Path) -> bool:
    """Fallback containment check matching `pipeline.security.is_contained`."""
    try:
        from pipeline.security import is_contained

        return is_contained(candidate, base)
    except ModuleNotFoundError:
        try:
            candidate.resolve().relative_to(base.resolve())
            return True
        except ValueError:
            return False


def _git_local_query(path: Path, *args: str, timeout: int = _CHECK_TIMEOUT) -> subprocess.CompletedProcess[str]:
    """Run a read-only local git command without proxies or interactive prompts."""
    hardening = (
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "protocol.file.allow=never",
        "-c", "http.followRedirects=false",
        "-c", "http.proxy=",
        "-c", "remote.origin.proxy=",
    )
    proxy_vars = {"http_proxy", "https_proxy", "all_proxy"}
    env = {k: v for k, v in os.environ.items() if k.lower() not in proxy_vars}
    env.update({"GIT_ALLOW_PROTOCOL": "https", "GIT_TERMINAL_PROMPT": "0"})
    return subprocess.run(  # noqa: S603 — read-only local git query
        ["git", *hardening, "-C", str(path), *args],  # noqa: S607 — git from PATH
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


def _is_standalone_git_clone(path: Path) -> bool:
    """Return True when `path` is the root of its own git checkout."""
    if not (path / ".git").exists():
        return False
    try:
        proc = _git_local_query(path, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    return Path(proc.stdout.strip()).resolve() == path.resolve()


def _git_head_info(path: Path) -> tuple[str | None, str | None, bool]:
    """Return `(head_sha, commit_date_iso, is_shallow)` for a local git checkout."""
    is_shallow = (path / ".git" / "shallow").is_file()
    try:
        proc = _git_local_query(path, "log", "-1", "--format=%H%x09%cI")
    except (OSError, subprocess.TimeoutExpired):
        return None, None, is_shallow
    if proc.returncode != 0:
        return None, None, is_shallow
    line = proc.stdout.strip()
    if not line:
        return None, None, is_shallow
    parts = line.split("\t", 1)
    head = parts[0].strip() or None
    commit_date = parts[1].strip() if len(parts) > 1 and parts[1].strip() else None
    return head, commit_date, is_shallow


# ---------------------------------------------------------------------------
# Registry helpers (reuse pipeline.detection.registry whenever available)
# ---------------------------------------------------------------------------

def _fallback_read_corpora(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []
    if not isinstance(data, dict):
        return []
    corpora = data.get("corpora") or []
    if not isinstance(corpora, list):
        return []
    return [entry for entry in corpora if isinstance(entry, dict)]


def _fallback_local_overlay_path(config_path: Path) -> Path:
    return config_path.with_name(f"{config_path.stem}.local{config_path.suffix}")


def _fallback_merged(path: Path) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for entry in [*_fallback_read_corpora(path), *_fallback_read_corpora(_fallback_local_overlay_path(path))]:
        name = entry.get("name")
        if not name:
            continue
        if name in merged:
            if any(entry.get(k) for k in _SOURCE_KEYS):
                for k in _SOURCE_KEYS:
                    if not entry.get(k):
                        merged[name].pop(k, None)
            merged[name].update(entry)
        else:
            merged[name] = dict(entry)
            order.append(name)
    return [merged[n] for n in order]


def _load_registry_functions() -> tuple[
    Callable[[Path], list[dict[str, Any]]],
    Callable[[Path], Path],
    Callable[[Path], list[dict[str, Any]]],
]:
    """Return `(_read_corpora, _local_overlay_path, _merged)` from registry, with PyYAML fallback."""
    try:
        from pipeline.detection.registry import _local_overlay_path, _merged, _read_corpora

        return _read_corpora, _local_overlay_path, _merged
    except ModuleNotFoundError:
        return _fallback_read_corpora, _fallback_local_overlay_path, _fallback_merged


# ---------------------------------------------------------------------------
# 1. MITRE ATT&CK release tracks provenance & integrity
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AttackSourceInfo:
    domain: str
    origin_or_url: str | None
    sha256: str | None
    collection_version: str | None
    collection_modified: str | None
    equivalent_release_asset_url: str | None = None
    published_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ATT&CK source metadata entry as a JSON-compatible dictionary."""
        return {
            "domain": self.domain,
            "origin_or_url": self.origin_or_url,
            "sha256": self.sha256,
            "collection_version": self.collection_version,
            "collection_modified": self.collection_modified,
            "equivalent_release_asset_url": self.equivalent_release_asset_url,
            "published_digest": self.published_digest,
        }


@dataclass(frozen=True)
class AttackTrackReport:
    release: str
    track: str
    directory: str
    manifest_path: str
    manifest_sha256: str | None
    date: str | None
    license: str
    sources: tuple[AttackSourceInfo, ...]
    exceptions: dict[str, str]
    expected_files: dict[str, str]
    missing_files: tuple[str, ...]
    mismatched_files: tuple[dict[str, str], ...]
    status: str
    capec_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ATT&CK track audit report as a JSON-compatible dictionary."""
        return {
            "release": self.release,
            "track": self.track,
            "directory": self.directory,
            "manifest_path": self.manifest_path,
            "manifest_sha256": self.manifest_sha256,
            "date": self.date,
            "license": self.license,
            "sources": [s.to_dict() for s in self.sources],
            "exceptions": dict(self.exceptions),
            "files": dict(self.expected_files),
            "missing_files": list(self.missing_files),
            "mismatched_files": [dict(m) for m in self.mismatched_files],
            "status": self.status,
            "capec_note": self.capec_note,
        }


def _inspect_attack_manifest(manifest_path: Path, repo_root: Path) -> AttackTrackReport:
    track_dir = manifest_path.parent
    manifest_sha = _sha256_file(manifest_path)
    rel_dir = _relative_posix(track_dir, repo_root)
    rel_manifest = _relative_posix(manifest_path, repo_root)
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return AttackTrackReport(
            release="unknown",
            track="unknown",
            directory=rel_dir,
            manifest_path=rel_manifest,
            manifest_sha256=manifest_sha,
            date=None,
            license="LicenseRef-MITRE-ATTACK",
            sources=(),
            exceptions={},
            expected_files={},
            missing_files=(),
            mismatched_files=({"file": manifest_path.name, "expected": "valid json", "actual": str(exc)},),
            status="integrity_drift",
        )

    if not isinstance(data, dict):
        return AttackTrackReport(
            release="unknown",
            track="unknown",
            directory=rel_dir,
            manifest_path=rel_manifest,
            manifest_sha256=manifest_sha,
            date=None,
            license="LicenseRef-MITRE-ATTACK",
            sources=(),
            exceptions={},
            expected_files={},
            missing_files=(),
            mismatched_files=({"file": manifest_path.name, "expected": "json object", "actual": type(data).__name__},),
            status="integrity_drift",
        )

    sources_out: list[AttackSourceInfo] = []
    for raw_src in data.get("sources") or []:
        if not isinstance(raw_src, dict):
            continue
        eq = raw_src.get("equivalent_release_asset")
        eq_dict = eq if isinstance(eq, dict) else {}
        origin_or_url = raw_src.get("url") or raw_src.get("origin")
        coll_ver = raw_src.get("collection_version") or eq_dict.get("collection_version")
        sources_out.append(
            AttackSourceInfo(
                domain=str(raw_src.get("domain") or "unknown"),
                origin_or_url=str(origin_or_url) if origin_or_url else None,
                sha256=str(raw_src["sha256"]) if raw_src.get("sha256") else None,
                collection_version=str(coll_ver) if coll_ver else None,
                collection_modified=str(raw_src["collection_modified"]) if raw_src.get("collection_modified") else None,
                equivalent_release_asset_url=str(eq_dict["url"]) if eq_dict.get("url") else None,
                published_digest=str(raw_src["published_digest"]) if raw_src.get("published_digest") else None,
            )
        )

    raw_exceptions = data.get("exceptions")
    exceptions = {str(k): str(v) for k, v in raw_exceptions.items()} if isinstance(raw_exceptions, dict) else {}
    has_capec = isinstance(data.get("capec"), dict) or any(
        "CAPEC" in k.upper() or "CAPEC" in v.upper() for k, v in exceptions.items()
    )
    license_str = "LicenseRef-MITRE-ATTACK AND LicenseRef-MITRE-CAPEC" if has_capec else "LicenseRef-MITRE-ATTACK"
    capec_note: str | None = None
    if has_capec:
        capec_info = data.get("capec")
        if isinstance(capec_info, dict):
            capec_note = (
                f"CAPEC entries ({capec_info.get('entries', 'unknown')}) carried from "
                f"{capec_info.get('carried_from', 'default track')} (upstream CAPEC version unrecorded)."
            )
        else:
            capec_note = (
                exceptions.get("mitre_index.json (CAPEC)")
                or "CAPEC entries included (upstream CAPEC version unrecorded)."
            )

    raw_files = data.get("files")
    expected_files: dict[str, str] = {}
    missing: list[str] = []
    mismatched: list[dict[str, str]] = []
    if not isinstance(raw_files, dict) or not raw_files:
        mismatched.append({"file": manifest_path.name, "expected": "non-empty files map", "actual": "missing/empty"})
    else:
        for fname in sorted(raw_files):
            expected_hash = str(raw_files[fname]).lower()
            expected_files[str(fname)] = expected_hash
            fpath = track_dir / str(fname)
            actual_hash = _sha256_file(fpath)
            if actual_hash is None:
                missing.append(str(fname))
            elif actual_hash != expected_hash:
                mismatched.append({"file": str(fname), "expected": expected_hash, "actual": actual_hash})

    if mismatched:
        status = "integrity_drift"
    elif missing:
        status = "missing_file"
    else:
        status = "ok"

    raw_date = data.get("built_at") or data.get("identified")
    return AttackTrackReport(
        release=str(data.get("release") or "unknown"),
        track=str(data.get("track") or "unknown"),
        directory=rel_dir,
        manifest_path=rel_manifest,
        manifest_sha256=manifest_sha,
        date=str(raw_date) if raw_date else None,
        license=license_str,
        sources=tuple(sources_out),
        exceptions=exceptions,
        expected_files=expected_files,
        missing_files=tuple(missing),
        mismatched_files=tuple(mismatched),
        status=status,
        capec_note=capec_note,
    )


def audit_attack_tracks(repo_root: Path) -> list[AttackTrackReport]:
    """Audit the default ATT&CK track and every versioned track under `pipeline/data/attack/*/`."""
    data_dir = repo_root / "pipeline" / "data"
    manifests: list[Path] = []
    default_manifest = data_dir / attack_data.MANIFEST_NAME
    if default_manifest.is_file():
        manifests.append(default_manifest)
    tracks_dir = data_dir / "attack"
    if tracks_dir.is_dir():
        manifests.extend(sorted(tracks_dir.glob(f"*/{attack_data.MANIFEST_NAME}")))
    return [_inspect_attack_manifest(m, repo_root) for m in manifests]


# ---------------------------------------------------------------------------
# 2. Detection-rule corpora provenance & integrity
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CorpusAuditEntry:
    name: str
    adapter: str
    enabled: bool
    source_type: str
    source_url: str | None
    license: str
    path: str
    revision_or_hash: dict[str, Any]
    status: str
    issues: tuple[str, ...]
    private: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this detection-corpus audit entry as a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "adapter": self.adapter,
            "enabled": self.enabled,
            "source_type": self.source_type,
            "source_url": self.source_url,
            "license": self.license,
            "path": self.path,
            "revision_or_hash": dict(self.revision_or_hash),
            "status": self.status,
            "issues": list(self.issues),
            "private": self.private,
        }


@dataclass(frozen=True)
class CorporaAuditReport:
    config_path: str
    corpora: tuple[CorpusAuditEntry, ...]
    private_redacted_count: int
    summary: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the aggregate detection-corpora audit report as a dictionary."""
        return {
            "config_path": self.config_path,
            "corpora": [c.to_dict() for c in self.corpora],
            "private_redacted_count": self.private_redacted_count,
            "summary": dict(self.summary),
        }


def _corpus_source_type_and_url(corpus: dict[str, Any]) -> tuple[str, str | None]:
    if corpus.get("tarball"):
        return "tarball", _strip_credentials(str(corpus["tarball"]))
    if corpus.get("git"):
        return "git", _strip_credentials(str(corpus["git"]))
    return "manual", None


def _read_tarball_sync_manifest(target: Path) -> tuple[dict[str, Any], list[str], list[str]]:
    """Read `<target>/.sync.json` and return `(revision_info, partial_issues, drift_issues)`."""
    sync_file = target / SYNC_MANIFEST_NAME
    if not sync_file.is_file():
        return {}, [f"missing {SYNC_MANIFEST_NAME} manifest"], []
    try:
        data = json.loads(sync_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, [], [f"invalid {SYNC_MANIFEST_NAME}: {exc}"]
    if not isinstance(data, dict):
        return {}, [], [f"invalid {SYNC_MANIFEST_NAME}: root is not a JSON object"]

    drift: list[str] = []
    sha256 = data.get("sha256")
    md5 = data.get("md5")
    sidecar_md5 = data.get("sidecar_md5")
    files = data.get("files")

    if not isinstance(sha256, str) or not sha256.strip():
        drift.append(f"incomplete {SYNC_MANIFEST_NAME}: missing sha256")
    if not isinstance(md5, str) or not md5.strip():
        drift.append(f"incomplete {SYNC_MANIFEST_NAME}: missing md5")
    if sidecar_md5 is not None and isinstance(md5, str) and str(sidecar_md5).strip().lower() != md5.strip().lower():
        drift.append(f"sidecar_md5 ({sidecar_md5}) does not match recorded md5 ({md5})")
    if not isinstance(files, int) or isinstance(files, bool) or files <= 0:
        drift.append(f"invalid {SYNC_MANIFEST_NAME}: files count must be > 0")

    revision_info: dict[str, Any] = {
        "sha256": sha256,
        "md5": md5,
        "sidecar_md5": sidecar_md5,
        "fetched_at": data.get("fetched_at"),
        "files": files,
        "size": data.get("size"),
    }
    return revision_info, [], drift


def audit_detection_corpora(
    config_path: Path,
    *,
    include_private: bool = False,
    repo_root: Path | None = None,
) -> CorporaAuditReport:
    """Audit detection-rule corpora declared in `config_path` and its `.local` overlay.

    When `include_private` is False (default), private entries (`private: true` or
    overlay-only entries unless explicitly `private: false`) are omitted completely
    and only counted in `private_redacted_count`.
    """
    read_corpora, local_overlay_path, merged_fn = _load_registry_functions()
    committed_names = {str(entry["name"]) for entry in read_corpora(config_path) if entry.get("name")}
    _ = local_overlay_path(config_path)  # documents overlay pairing with `merged_fn`
    merged = merged_fn(config_path)

    entries: list[CorpusAuditEntry] = []
    private_redacted = 0

    for corpus in merged:
        name = str(corpus.get("name") or "")
        if not name:
            continue
        in_committed = name in committed_names
        explicit_private = corpus.get("private")
        is_private = (explicit_private is True) or (not in_committed and explicit_private is not False)

        if is_private and not include_private:
            private_redacted += 1
            continue

        adapter = str(corpus.get("adapter") or "unknown")
        enabled = bool(corpus.get("enabled", True))
        source_type, source_url = _corpus_source_type_and_url(corpus)
        license_name = str(corpus.get("license") or "unknown")
        raw_path = str(corpus.get("path") or "")

        if not enabled:
            entries.append(
                CorpusAuditEntry(
                    name=name,
                    adapter=adapter,
                    enabled=False,
                    source_type=source_type,
                    source_url=source_url,
                    license=license_name,
                    path=raw_path,
                    revision_or_hash={},
                    status="disabled",
                    issues=(),
                    private=is_private,
                )
            )
            continue

        partial_issues: list[str] = []
        drift_issues: list[str] = []
        revision_info: dict[str, Any] = {}

        if not raw_path or raw_path == ".":
            partial_issues.append("no path configured")
        else:
            target = _resolve_corpus_path(raw_path, repo_root)
            staging = target.parent / f".{target.name}.staging"
            previous = target.parent / f".{target.name}.previous"
            if staging.exists():
                partial_issues.append(f"leftover staging directory: {staging.name}")
            if previous.exists():
                partial_issues.append(f"leftover previous directory: {previous.name}")

            if not target.exists():
                partial_issues.append("corpus directory is missing")
            elif source_type == "git":
                if not _is_standalone_git_clone(target):
                    partial_issues.append("directory is not a valid standalone git clone")
                else:
                    head_sha, commit_date, is_shallow = _git_head_info(target)
                    if not head_sha:
                        partial_issues.append("could not read git HEAD revision")
                    else:
                        revision_info = {
                            "git_head": head_sha,
                            "commit_date": commit_date,
                            "shallow": is_shallow,
                        }
            elif source_type == "tarball":
                revision_info, t_partial, t_drift = _read_tarball_sync_manifest(target)
                partial_issues.extend(t_partial)
                drift_issues.extend(t_drift)
            else:
                try:
                    has_files = any(target.iterdir())
                except OSError:
                    has_files = False
                if not has_files:
                    partial_issues.append("manual corpus directory is empty")

        if drift_issues:
            status = "integrity_drift"
        elif partial_issues:
            status = "partial_sync"
        else:
            status = "ok"

        entries.append(
            CorpusAuditEntry(
                name=name,
                adapter=adapter,
                enabled=True,
                source_type=source_type,
                source_url=source_url,
                license=license_name,
                path=raw_path,
                revision_or_hash=revision_info,
                status=status,
                issues=tuple([*drift_issues, *partial_issues]),
                private=is_private,
            )
        )

    counts = {"total_visible": len(entries), "ok": 0, "disabled": 0, "partial_sync": 0, "integrity_drift": 0}
    for entry in entries:
        counts[entry.status] = counts.get(entry.status, 0) + 1

    return CorporaAuditReport(
        config_path=str(config_path),
        corpora=tuple(entries),
        private_redacted_count=private_redacted,
        summary=counts,
    )


def build_analysis_provenance_link(
    repo_root: Path,
    config_path: Path | None = None,
    *,
    include_private: bool = False,
) -> dict[str, Any]:
    """Link the active `ATTACK_RELEASE` track and public corpus provenance to an analysis/report."""
    raw_req = attack_data.requested()
    normalized = raw_req[1:] if raw_req[:1].lower() == "v" and raw_req[1:2].isdigit() else raw_req
    tracks = audit_attack_tracks(repo_root)

    matched: AttackTrackReport | None = None
    if normalized in ("", "default"):
        matched = next((t for t in tracks if t.track == "default"), None)
    else:
        matched = next((t for t in tracks if t.release == normalized), None)

    cfg = config_path if config_path is not None else repo_root / "detection_corpora.yaml"
    corpora_report = audit_detection_corpora(cfg, include_private=include_private, repo_root=repo_root)

    return {
        "attack_requested": raw_req or "default",
        "attack_release": matched.release if matched else None,
        "attack_track": matched.track if matched else None,
        "attack_status": matched.status if matched else "unknown",
        "attack_manifest_sha256": matched.manifest_sha256 if matched else None,
        "attack_license": matched.license if matched else None,
        "attack_file_hashes": dict(matched.expected_files) if matched else {},
        "corpora_summary": dict(corpora_report.summary),
        "corpora_private_redacted_count": corpora_report.private_redacted_count,
        "corpora": [
            {
                "name": c.name,
                "adapter": c.adapter,
                "source_type": c.source_type,
                "license": c.license,
                "status": c.status,
                "revision_or_hash": dict(c.revision_or_hash),
            }
            for c in corpora_report.corpora
        ],
    }


# ---------------------------------------------------------------------------
# 3. Read-only upstream update checks
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CorpusUpdateStatus:
    name: str
    source_type: str
    status: str
    current_revision: str | None
    upstream_revision: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this corpus update-check status as a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "source_type": self.source_type,
            "status": self.status,
            "current_revision": self.current_revision,
            "upstream_revision": self.upstream_revision,
            "detail": self.detail,
        }


def _default_fetch_text(url: str, timeout: int) -> str | None:
    try:
        from pipeline.detection.sync import _fetch_text

        return _fetch_text(url, timeout=timeout)
    except ModuleNotFoundError:
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})  # noqa: S310 — validated upstream
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — validated upstream
                return resp.read(4096).decode("utf-8", errors="replace")
        except (urllib.error.URLError, OSError, TimeoutError, ValueError, http.client.HTTPException):
            return None


def _default_git_ls_remote(remote: str, timeout: int) -> str | None:
    from pipeline.detection.sync import GIT_HARDENING, git_environment, git_resolve_pin
    from pipeline.web_capture import CaptureError

    try:
        pin = git_resolve_pin(remote)
    except CaptureError:
        return None
    pinned = ["-c", pin] if pin else []
    cmd = ["git", *GIT_HARDENING, *pinned, "ls-remote", remote, "HEAD"]
    try:
        proc = subprocess.run(  # noqa: S603 — https remote, hardened
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=git_environment(),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _parse_md5_token(text: str | None) -> str | None:
    if not text:
        return None
    stripped = text.strip()
    if not stripped:
        return None
    token = stripped.split()[0].lower()
    return token if _MD5_RE.fullmatch(token) else None


def _parse_git_head_token(text: str | None) -> str | None:
    if not text:
        return None
    stripped = text.strip()
    if not stripped:
        return None
    token = stripped.split()[0].lower()
    return token if _HEX_SHA_RE.fullmatch(token) else None


def check_corpus_updates(
    config_path: Path,
    *,
    repo_root: Path | None = None,
    offline: bool = False,
    include_private: bool = False,
    timeout: int = 15,
    fetcher: Callable[[str, int], str | None] | None = None,
    git_ls_remote: Callable[[str, int], str | None] | None = None,
) -> list[CorpusUpdateStatus]:
    """Check upstream revisions read-only without replacing active data.

    Refuses all network calls when `offline=True` or any offline environment flag is set.
    """
    report = audit_detection_corpora(config_path, include_private=include_private, repo_root=repo_root)
    offline_active = offline or is_offline_env()
    results: list[CorpusUpdateStatus] = []

    for entry in report.corpora:
        if not entry.enabled:
            results.append(
                CorpusUpdateStatus(entry.name, entry.source_type, "disabled", None, None, "corpus is disabled")
            )
            continue
        if entry.source_type == "manual":
            results.append(
                CorpusUpdateStatus(
                    entry.name,
                    entry.source_type,
                    "manual_skipped",
                    None,
                    None,
                    "no remote configured (manual corpus)",
                )
            )
            continue
        if offline_active:
            cur = (
                entry.revision_or_hash.get("git_head")
                if entry.source_type == "git"
                else entry.revision_or_hash.get("md5")
            )
            results.append(
                CorpusUpdateStatus(
                    entry.name,
                    entry.source_type,
                    "offline_skipped",
                    str(cur) if cur else None,
                    None,
                    "skipped because offline mode is active",
                )
            )
            continue

        if entry.source_type == "git":
            from pipeline.detection.sync import git_remote_refusal

            remote = entry.source_url or ""
            cur_sha = str(entry.revision_or_hash.get("git_head") or "") or None
            refusal = git_remote_refusal(remote)
            if refusal:
                results.append(
                    CorpusUpdateStatus(entry.name, "git", "blocked_remote", cur_sha, None, refusal)
                )
                continue
            ls_fn = git_ls_remote if git_ls_remote is not None else _default_git_ls_remote
            try:
                raw_out = ls_fn(remote, timeout)
            except Exception as exc:
                results.append(
                    CorpusUpdateStatus(
                        entry.name, "git", "unreachable", cur_sha, None, f"upstream error: {type(exc).__name__}"
                    )
                )
                continue
            upstream_sha = _parse_git_head_token(raw_out)
            if upstream_sha is None:
                results.append(
                    CorpusUpdateStatus(
                        entry.name, "git", "unreachable", cur_sha, None, "upstream HEAD unavailable or invalid"
                    )
                )
            elif cur_sha and upstream_sha == cur_sha.lower():
                results.append(
                    CorpusUpdateStatus(
                        entry.name, "git", "up_to_date", cur_sha, upstream_sha, "local HEAD matches upstream"
                    )
                )
            else:
                results.append(
                    CorpusUpdateStatus(
                        entry.name, "git", "update_available", cur_sha, upstream_sha, "upstream HEAD differs from local"
                    )
                )
            continue

        # Tarball source
        from pipeline.web_capture import CaptureError, validate_url

        tarball_url = entry.source_url or ""
        cur_md5 = str(entry.revision_or_hash.get("md5") or "") or None
        try:
            validate_url(tarball_url)
        except CaptureError as exc:
            results.append(
                CorpusUpdateStatus(entry.name, "tarball", "blocked_remote", cur_md5, None, f"blocked URL: {exc}")
            )
            continue
        fetch_fn = fetcher if fetcher is not None else _default_fetch_text
        try:
            raw_sidecar = fetch_fn(f"{tarball_url}.md5", timeout)
        except Exception as exc:
            results.append(
                CorpusUpdateStatus(
                    entry.name, "tarball", "unreachable", cur_md5, None, f"sidecar fetch failed: {type(exc).__name__}"
                )
            )
            continue
        upstream_md5 = _parse_md5_token(raw_sidecar)
        if upstream_md5 is None:
            results.append(
                CorpusUpdateStatus(
                    entry.name, "tarball", "unreachable", cur_md5, None, "upstream .md5 sidecar unavailable or invalid"
                )
            )
        elif cur_md5 and upstream_md5 == cur_md5.lower():
            results.append(
                CorpusUpdateStatus(
                    entry.name, "tarball", "up_to_date", cur_md5, upstream_md5, "local md5 matches upstream sidecar"
                )
            )
        else:
            results.append(
                CorpusUpdateStatus(
                    entry.name, "tarball", "update_available", cur_md5, upstream_md5, "upstream .md5 sidecar differs"
                )
            )

    return results


# ---------------------------------------------------------------------------
# 4. Pre-activation staging validation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StagingValidationResult:
    valid: bool
    corpus_name: str
    adapter: str
    archive_sha256: str | None
    archive_md5: str | None
    file_count: int
    parsed_rule_count: int
    skipped_unsafe_members: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this staged tarball validation result as a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "corpus_name": self.corpus_name,
            "adapter": self.adapter,
            "archive_sha256": self.archive_sha256,
            "archive_md5": self.archive_md5,
            "file_count": self.file_count,
            "parsed_rule_count": self.parsed_rule_count,
            "skipped_unsafe_members": self.skipped_unsafe_members,
            "reason": self.reason,
        }


def validate_staged_tarball(
    archive_path: Path,
    corpus: dict[str, Any],
    *,
    expected_sha256: str | None = None,
    expected_md5: str | None = None,
) -> StagingValidationResult:
    """Validate a downloaded tarball in an isolated temp dir before activating it.

    Checks archive integrity (SHA-256 / MD5 when provided), extracts only safe members
    via `pipeline.detection.sync._safe_members`, and confirms the corpus adapter parses
    at least one valid rule.
    """
    from pipeline.detection.registry import _ADAPTERS
    from pipeline.detection.sync import _TRUNCATED_ARCHIVE, _safe_members

    name = str(corpus.get("name") or "unknown")
    adapter_key = str(corpus.get("adapter") or "")
    adapter = _ADAPTERS.get(adapter_key)
    if adapter is None:
        return StagingValidationResult(
            valid=False,
            corpus_name=name,
            adapter=adapter_key,
            archive_sha256=None,
            archive_md5=None,
            file_count=0,
            parsed_rule_count=0,
            skipped_unsafe_members=0,
            reason=f"unknown adapter {adapter_key!r}",
        )
    if not archive_path.is_file():
        return StagingValidationResult(
            valid=False,
            corpus_name=name,
            adapter=adapter_key,
            archive_sha256=None,
            archive_md5=None,
            file_count=0,
            parsed_rule_count=0,
            skipped_unsafe_members=0,
            reason=f"archive file not found: {archive_path}",
        )

    actual_sha256, actual_md5 = _hashes_file(archive_path)
    if expected_sha256 is not None and actual_sha256 != expected_sha256.strip().lower():
        return StagingValidationResult(
            valid=False,
            corpus_name=name,
            adapter=adapter_key,
            archive_sha256=actual_sha256,
            archive_md5=actual_md5,
            file_count=0,
            parsed_rule_count=0,
            skipped_unsafe_members=0,
            reason=f"checksum mismatch: expected sha256 {expected_sha256.strip().lower()}, got {actual_sha256}",
        )
    if expected_md5 is not None and actual_md5 != expected_md5.strip().lower():
        return StagingValidationResult(
            valid=False,
            corpus_name=name,
            adapter=adapter_key,
            archive_sha256=actual_sha256,
            archive_md5=actual_md5,
            file_count=0,
            parsed_rule_count=0,
            skipped_unsafe_members=0,
            reason=f"checksum mismatch: expected md5 {expected_md5.strip().lower()}, got {actual_md5}",
        )

    with tempfile.TemporaryDirectory(prefix="cti-stage-") as tmp:
        stage_dir = Path(tmp)
        try:
            tar = tarfile.open(archive_path, mode="r:*")
        except (tarfile.TarError, *_TRUNCATED_ARCHIVE, OSError) as exc:
            return StagingValidationResult(
                valid=False,
                corpus_name=name,
                adapter=adapter_key,
                archive_sha256=actual_sha256,
                archive_md5=actual_md5,
                file_count=0,
                parsed_rule_count=0,
                skipped_unsafe_members=0,
                reason=f"invalid or corrupt archive: {exc}",
            )

        try:
            with tar:
                members, skipped = _safe_members(tar, stage_dir)
                file_members = [m for m in members if m.isfile()]
                if not members or not file_members:
                    return StagingValidationResult(
                        valid=False,
                        corpus_name=name,
                        adapter=adapter_key,
                        archive_sha256=actual_sha256,
                        archive_md5=actual_md5,
                        file_count=0,
                        parsed_rule_count=0,
                        skipped_unsafe_members=skipped,
                        reason="archive contains no extractable regular files",
                    )
                kwargs: dict[str, Any] = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
                tar.extractall(stage_dir, members=members, **kwargs)  # noqa: S202 — _safe_members + data filter
        except (tarfile.TarError, *_TRUNCATED_ARCHIVE, OSError) as exc:
            return StagingValidationResult(
                valid=False,
                corpus_name=name,
                adapter=adapter_key,
                archive_sha256=actual_sha256,
                archive_md5=actual_md5,
                file_count=0,
                parsed_rule_count=0,
                skipped_unsafe_members=0,
                reason=f"archive extraction failed: {exc}",
            )

        subdir = str(corpus.get("subdir") or "").strip()
        if subdir:
            sub_posix = PurePosixPath(subdir)
            if sub_posix.is_absolute() or ".." in sub_posix.parts or "\x00" in subdir:
                return StagingValidationResult(
                    valid=False,
                    corpus_name=name,
                    adapter=adapter_key,
                    archive_sha256=actual_sha256,
                    archive_md5=actual_md5,
                    file_count=len(file_members),
                    parsed_rule_count=0,
                    skipped_unsafe_members=skipped,
                    reason=f"unsafe subdir {subdir!r}",
                )
            parse_root = stage_dir / subdir
        else:
            parse_root = stage_dir

        if not _is_contained(parse_root, stage_dir) or not parse_root.is_dir():
            return StagingValidationResult(
                valid=False,
                corpus_name=name,
                adapter=adapter_key,
                archive_sha256=actual_sha256,
                archive_md5=actual_md5,
                file_count=len(file_members),
                parsed_rule_count=0,
                skipped_unsafe_members=skipped,
                reason=f"configured subdir {subdir!r} missing from staged archive",
            )

        rules = list(
            adapter.parse(
                parse_root,
                corpus=name,
                license=str(corpus.get("license") or "unknown"),
            )
        )
        if not rules:
            return StagingValidationResult(
                valid=False,
                corpus_name=name,
                adapter=adapter_key,
                archive_sha256=actual_sha256,
                archive_md5=actual_md5,
                file_count=len(file_members),
                parsed_rule_count=0,
                skipped_unsafe_members=skipped,
                reason=f"adapter {adapter_key!r} parsed 0 valid rules from staged archive",
            )

        return StagingValidationResult(
            valid=True,
            corpus_name=name,
            adapter=adapter_key,
            archive_sha256=actual_sha256,
            archive_md5=actual_md5,
            file_count=len(file_members),
            parsed_rule_count=len(rules),
            skipped_unsafe_members=skipped,
            reason=f"validated {len(rules)} rules across {len(file_members)} files",
        )


# ---------------------------------------------------------------------------
# 5. Offline snapshots & rollback
# ---------------------------------------------------------------------------

def snapshot_validated_corpus(
    corpus: dict[str, Any],
    snapshot_root: Path,
    *,
    repo_root: Path | None = None,
) -> Path:
    """Create a timestamped, checksum-recorded offline snapshot of a validated corpus."""
    name = str(corpus.get("name") or "")
    if not _is_safe_name(name):
        raise ValueError(f"Invalid corpus name for snapshot: {name!r}")

    raw_path = str(corpus.get("path") or "")
    if not raw_path or raw_path == ".":
        raise ValueError(f"Corpus {name!r} has no path configured")
    target = _resolve_corpus_path(raw_path, repo_root)
    if not target.is_dir():
        raise FileNotFoundError(f"Corpus directory does not exist: {target}")

    created_at = datetime.now(timezone.utc)
    timestamp = created_at.strftime("%Y%m%dT%H%M%S%fZ")
    snap_dir = snapshot_root / name / timestamp
    snap_dir.mkdir(parents=True, exist_ok=True)
    archive_path = snap_dir / SNAPSHOT_ARCHIVE_NAME

    file_count = 0
    with tarfile.open(archive_path, mode="w:gz") as tar:
        for item in sorted(target.rglob("*")):
            if item.is_symlink():
                continue
            rel = item.relative_to(target).as_posix()
            tar.add(item, arcname=rel, recursive=False)
            if item.is_file():
                file_count += 1

    archive_sha256 = _sha256_file(archive_path)
    if archive_sha256 is None:
        raise OSError(f"Failed to hash snapshot archive {archive_path}")

    source_type, _ = _corpus_source_type_and_url(corpus)
    revision_or_hash: dict[str, Any] = {}
    if source_type == "git" and _is_standalone_git_clone(target):
        head_sha, commit_date, is_shallow = _git_head_info(target)
        revision_or_hash = {"git_head": head_sha, "commit_date": commit_date, "shallow": is_shallow}
    elif (target / SYNC_MANIFEST_NAME).is_file():
        revision_or_hash, _, _ = _read_tarball_sync_manifest(target)

    manifest = {
        "name": name,
        "adapter": str(corpus.get("adapter") or "unknown"),
        "license": str(corpus.get("license") or "unknown"),
        "created_at": created_at.isoformat(timespec="seconds"),
        "archive_sha256": archive_sha256,
        "revision_or_hash": revision_or_hash,
        "file_count": file_count,
    }
    (snap_dir / SNAPSHOT_MANIFEST_NAME).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return snap_dir


@dataclass(frozen=True)
class RollbackResult:
    ok: bool
    corpus_name: str
    snapshot_id: str | None
    target_path: str
    restored_files: int
    rebuild_command: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this offline rollback result as a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "corpus_name": self.corpus_name,
            "snapshot_id": self.snapshot_id,
            "target_path": self.target_path,
            "restored_files": self.restored_files,
            "rebuild_command": self.rebuild_command,
            "reason": self.reason,
        }


def _select_snapshot_dir(corpus_dir: Path, snapshot_id: str | None) -> tuple[Path | None, str | None]:
    if snapshot_id is not None:
        if not _is_safe_name(snapshot_id):
            return None, f"invalid snapshot_id {snapshot_id!r}"
        candidate = corpus_dir / snapshot_id
        if not candidate.is_dir():
            return None, f"snapshot {snapshot_id!r} not found under {corpus_dir}"
        return candidate, None

    if not corpus_dir.is_dir():
        return None, f"no snapshots directory found at {corpus_dir}"
    candidates = sorted(
        (
            p
            for p in corpus_dir.iterdir()
            if p.is_dir() and (p / SNAPSHOT_MANIFEST_NAME).is_file() and (p / SNAPSHOT_ARCHIVE_NAME).is_file()
        ),
        key=lambda p: p.name,
        reverse=True,
    )
    if not candidates:
        return None, f"no valid snapshots found under {corpus_dir}"
    return candidates[0], None


def rollback_corpus_offline(
    corpus_name: str,
    target_path: Path,
    snapshot_root: Path,
    *,
    snapshot_id: str | None = None,
) -> RollbackResult:
    """Restore a validated offline snapshot atomically without touching the network.

    Verifies `corpus.tar.gz` SHA-256 against `snapshot.json` before modifying `target_path`.
    """
    from pipeline.detection.sync import _TRUNCATED_ARCHIVE, _safe_members

    if not _is_safe_name(corpus_name):
        return RollbackResult(
            ok=False,
            corpus_name=corpus_name,
            snapshot_id=snapshot_id,
            target_path=str(target_path),
            restored_files=0,
            rebuild_command=REBUILD_COMMAND,
            reason=f"invalid corpus name {corpus_name!r}",
        )

    snap_dir, err = _select_snapshot_dir(snapshot_root / corpus_name, snapshot_id)
    if snap_dir is None:
        return RollbackResult(
            ok=False,
            corpus_name=corpus_name,
            snapshot_id=snapshot_id,
            target_path=str(target_path),
            restored_files=0,
            rebuild_command=REBUILD_COMMAND,
            reason=err or "snapshot not found",
        )

    manifest_path = snap_dir / SNAPSHOT_MANIFEST_NAME
    archive_path = snap_dir / SNAPSHOT_ARCHIVE_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return RollbackResult(
            ok=False,
            corpus_name=corpus_name,
            snapshot_id=snap_dir.name,
            target_path=str(target_path),
            restored_files=0,
            rebuild_command=REBUILD_COMMAND,
            reason=f"unreadable snapshot manifest: {exc}",
        )

    if not isinstance(manifest, dict) or manifest.get("name") != corpus_name:
        return RollbackResult(
            ok=False,
            corpus_name=corpus_name,
            snapshot_id=snap_dir.name,
            target_path=str(target_path),
            restored_files=0,
            rebuild_command=REBUILD_COMMAND,
            reason="snapshot manifest name mismatch",
        )

    expected_sha = str(manifest.get("archive_sha256") or "").strip().lower()
    if not expected_sha:
        return RollbackResult(
            ok=False,
            corpus_name=corpus_name,
            snapshot_id=snap_dir.name,
            target_path=str(target_path),
            restored_files=0,
            rebuild_command=REBUILD_COMMAND,
            reason="snapshot manifest missing archive_sha256",
        )

    actual_sha = _sha256_file(archive_path)
    if actual_sha is None or actual_sha != expected_sha:
        return RollbackResult(
            ok=False,
            corpus_name=corpus_name,
            snapshot_id=snap_dir.name,
            target_path=str(target_path),
            restored_files=0,
            rebuild_command=REBUILD_COMMAND,
            reason=f"snapshot checksum mismatch: expected {expected_sha}, got {actual_sha}",
        )

    target_path.parent.mkdir(parents=True, exist_ok=True)
    staging = target_path.parent / f".{target_path.name}.rollback.staging"
    previous = target_path.parent / f".{target_path.name}.rollback.previous"
    if staging.exists():
        shutil.rmtree(staging)

    restored_files = 0
    try:
        staging.mkdir(parents=True)
        try:
            with tarfile.open(archive_path, mode="r:*") as tar:
                members, _ = _safe_members(tar, staging)
                restored_files = sum(1 for m in members if m.isfile())
                if not members or restored_files == 0:
                    return RollbackResult(
                        ok=False,
                        corpus_name=corpus_name,
                        snapshot_id=snap_dir.name,
                        target_path=str(target_path),
                        restored_files=0,
                        rebuild_command=REBUILD_COMMAND,
                        reason="snapshot archive contains no extractable regular files",
                    )
                kwargs: dict[str, Any] = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
                tar.extractall(staging, members=members, **kwargs)  # noqa: S202 — _safe_members + data filter
        except (tarfile.TarError, *_TRUNCATED_ARCHIVE, OSError) as exc:
            return RollbackResult(
                ok=False,
                corpus_name=corpus_name,
                snapshot_id=snap_dir.name,
                target_path=str(target_path),
                restored_files=0,
                rebuild_command=REBUILD_COMMAND,
                reason=f"snapshot extraction failed: {exc}",
            )

        try:
            if previous.exists():
                shutil.rmtree(previous)
            if target_path.exists():
                target_path.rename(previous)
        except OSError as exc:
            return RollbackResult(
                ok=False,
                corpus_name=corpus_name,
                snapshot_id=snap_dir.name,
                target_path=str(target_path),
                restored_files=0,
                rebuild_command=REBUILD_COMMAND,
                reason=f"could not move active corpus aside: {exc}",
            )

        try:
            staging.rename(target_path)
        except OSError as exc:
            if previous.exists() and not target_path.exists():
                try:
                    previous.rename(target_path)
                except OSError:
                    pass
            return RollbackResult(
                ok=False,
                corpus_name=corpus_name,
                snapshot_id=snap_dir.name,
                target_path=str(target_path),
                restored_files=0,
                rebuild_command=REBUILD_COMMAND,
                reason=f"could not activate restored snapshot: {exc}",
            )

        shutil.rmtree(previous, ignore_errors=True)
        return RollbackResult(
            ok=True,
            corpus_name=corpus_name,
            snapshot_id=snap_dir.name,
            target_path=str(target_path),
            restored_files=restored_files,
            rebuild_command=REBUILD_COMMAND,
            reason=f"restored snapshot {snap_dir.name} ({restored_files} files); rebuild with: {REBUILD_COMMAND}",
        )
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


# ---------------------------------------------------------------------------
# Markdown formatting helpers for CLI & GitHub Actions summaries
# ---------------------------------------------------------------------------

def format_inventory_markdown(
    attack_tracks: list[AttackTrackReport],
    corpora_report: CorporaAuditReport | None,
) -> str:
    """Format ATT&CK tracks and detection corpora provenance as Markdown tables."""
    lines = ["## MITRE ATT&CK release tracks", ""]
    lines.append("| Release | Track | Directory | Files | License | Status |")
    lines.append("|---|---|---|---:|---|---|")
    for track in attack_tracks:
        lines.append(
            f"| `{track.release}` | `{track.track}` | `{track.directory}` | "
            f"{len(track.expected_files)} | `{track.license}` | `{track.status}` |"
        )
        if track.missing_files:
            lines.append(f"|  |  | Missing: {', '.join(track.missing_files)} |  |  |  |")
        if track.mismatched_files:
            names = ", ".join(m["file"] for m in track.mismatched_files)
            lines.append(f"|  |  | Mismatched: {names} |  |  |  |")

    if corpora_report is not None:
        lines.extend(["", "## Detection-rule corpora", ""])
        lines.append("| Corpus | Format | Source | Enabled | License | Revision / Hash | Status |")
        lines.append("|---|---|---|---|---|---|---|")
        for c in corpora_report.corpora:
            rev = (
                c.revision_or_hash.get("git_head")
                or c.revision_or_hash.get("sha256")
                or c.revision_or_hash.get("md5")
                or "-"
            )
            short_rev = str(rev)[:12] if rev != "-" else "-"
            lines.append(
                f"| `{c.name}` | `{c.adapter}` | `{c.source_type}` | "
                f"{'yes' if c.enabled else 'no'} | `{c.license}` | `{short_rev}` | `{c.status}` |"
            )
        if corpora_report.private_redacted_count:
            lines.append(
                f"\n_Redacted private corpora: {corpora_report.private_redacted_count} (omitted from public output)._"
            )
    return "\n".join(lines) + "\n"


def format_updates_markdown(updates: list[CorpusUpdateStatus]) -> str:
    """Format upstream update check results as a Markdown table."""
    lines = ["## Detection-rule corpus update check", ""]
    lines.append("| Corpus | Source | Status | Current | Upstream | Detail |")
    lines.append("|---|---|---|---|---|---|")
    for u in updates:
        cur = u.current_revision[:12] if u.current_revision else "-"
        up = u.upstream_revision[:12] if u.upstream_revision else "-"
        lines.append(
            f"| `{u.name}` | `{u.source_type}` | `{u.status}` | `{cur}` | `{up}` | {u.detail} |"
        )
    return "\n".join(lines) + "\n"
