#!/usr/bin/env python3
"""Audit provenance, licenses, revisions, and hashes of distributed NLP models (#1466).

Subcommands:
    inventory       Offline manifest listing + drift check against docker/warm_models.py.
    verify-cache    100% offline SHA-256 and revision verification of a local model cache.
    check-updates   Read-only upstream metadata check (no weight downloads, no mutations).

Only the Python 3.12+ standard library is used.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO_ROOT / "requirements" / "nlp-models.toml"
ALLOWED_PROVIDERS = frozenset({"huggingface", "spacy"})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})
OFFLINE_ENV_VARS = ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "CTIPARSOR_OFFLINE")
WARM_MODELS_RELPATH = Path("docker") / "warm_models.py"
WARM_MODELS_ENV_VARS = frozenset({"TTP_EMBEDDING_MODEL", "CYNER_MODEL", "GLINER_MODEL"})
HASH_CHUNK_SIZE = 65536


class ManifestError(ValueError):
    """Raised when requirements/nlp-models.toml fails validation."""


@dataclass(frozen=True)
class ModelResource:
    id: str
    provider: str
    repo: str
    package: str
    env_var: str
    default_id: str
    enabled_by_default: bool
    usage: str
    license: str
    license_source: str
    license_notes: str
    approved_revision: str
    expected_sha256: dict[str, str]
    rebuilds_indexes: tuple[str, ...]
    rebuild_command: str
    eval_gate: str
    rollback_instructions: str


def _is_env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in TRUTHY_ENV


def _offline_reason(explicit_offline: bool) -> str | None:
    if explicit_offline:
        return "--offline flag"
    for name in OFFLINE_ENV_VARS:
        if _is_env_truthy(name):
            return f"{name}={os.getenv(name, '')}"
    return None


def _require_str(entry: dict[str, Any], field: str, model_id: str, *, allow_empty: bool = False) -> str:
    value = entry.get(field)
    if value is None and allow_empty:
        return ""
    if not isinstance(value, str):
        raise ManifestError(f"Model {model_id!r}: field {field!r} must be a string")
    value = value.strip()
    if not allow_empty and not value:
        raise ManifestError(f"Model {model_id!r}: field {field!r} must be non-empty")
    return value


def _validate_rel_filename(name: str, model_id: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ManifestError(f"Model {model_id!r}: expected_sha256 contains an empty filename")
    clean = name.strip().replace("\\", "/")
    path = Path(clean)
    if path.is_absolute() or ".." in path.parts or clean.startswith("/"):
        raise ManifestError(f"Model {model_id!r}: unsafe path in expected_sha256: {name!r}")
    return clean


def _validate_revision(revision: str, model_id: str) -> str:
    if not revision:
        return ""
    if any(ch.isspace() for ch in revision) or "/" in revision or "\\" in revision or ".." in revision:
        raise ManifestError(f"Model {model_id!r}: invalid approved_revision {revision!r}")
    return revision


def load_manifest(path: Path) -> list[ModelResource]:
    """Load and strictly validate the NLP model manifest TOML."""
    if not path.is_file():
        raise ManifestError(f"Manifest not found: {path}")
    with path.open("rb") as fh:
        raw = tomllib.load(fh)

    if raw.get("schema_version") != 1:
        raise ManifestError(f"Unsupported schema_version: {raw.get('schema_version')!r} (expected 1)")

    raw_models = raw.get("models")
    if not isinstance(raw_models, list) or not raw_models:
        raise ManifestError("Manifest must contain a non-empty [[models]] array")

    models: list[ModelResource] = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(raw_models):
        if not isinstance(entry, dict):
            raise ManifestError(f"models[{index}] must be a TOML table")
        model_id = _require_str(entry, "id", f"models[{index}]")
        if model_id in seen_ids:
            raise ManifestError(f"Duplicate model id in manifest: {model_id!r}")
        seen_ids.add(model_id)

        provider = _require_str(entry, "provider", model_id)
        if provider not in ALLOWED_PROVIDERS:
            raise ManifestError(
                f"Model {model_id!r}: unsupported provider {provider!r} (allowed: {sorted(ALLOWED_PROVIDERS)})"
            )

        package = _require_str(entry, "package", model_id, allow_empty=True)
        if provider == "spacy" and not package:
            raise ManifestError(f"Model {model_id!r}: spaCy models require a non-empty 'package'")

        enabled = entry.get("enabled_by_default")
        if not isinstance(enabled, bool):
            raise ManifestError(f"Model {model_id!r}: 'enabled_by_default' must be a boolean")

        approved_revision = _validate_revision(
            _require_str(entry, "approved_revision", model_id, allow_empty=True),
            model_id,
        )

        raw_hashes = entry.get("expected_sha256", {})
        if not isinstance(raw_hashes, dict):
            raise ManifestError(f"Model {model_id!r}: 'expected_sha256' must be a table")
        expected_sha256: dict[str, str] = {}
        for filename, digest in raw_hashes.items():
            safe_name = _validate_rel_filename(str(filename), model_id)
            if not isinstance(digest, str):
                raise ManifestError(f"Model {model_id!r}: expected_sha256[{safe_name!r}] must be a string")
            normalized = digest.strip().lower()
            if not SHA256_RE.match(normalized):
                raise ManifestError(
                    f"Model {model_id!r}: invalid SHA-256 for {safe_name!r}: {digest!r} (expected 64 hex chars)"
                )
            expected_sha256[safe_name] = normalized

        raw_indexes = entry.get("rebuilds_indexes", [])
        if not isinstance(raw_indexes, list) or not all(isinstance(i, str) and i.strip() for i in raw_indexes):
            raise ManifestError(f"Model {model_id!r}: 'rebuilds_indexes' must be a list of non-empty strings")

        models.append(
            ModelResource(
                id=model_id,
                provider=provider,
                repo=_require_str(entry, "repo", model_id),
                package=package,
                env_var=_require_str(entry, "env_var", model_id, allow_empty=True),
                default_id=_require_str(entry, "default_id", model_id, allow_empty=True),
                enabled_by_default=enabled,
                usage=_require_str(entry, "usage", model_id),
                license=_require_str(entry, "license", model_id, allow_empty=True),
                license_source=_require_str(entry, "license_source", model_id, allow_empty=True),
                license_notes=_require_str(entry, "license_notes", model_id, allow_empty=True),
                approved_revision=approved_revision,
                expected_sha256=expected_sha256,
                rebuilds_indexes=tuple(i.strip() for i in raw_indexes),
                rebuild_command=_require_str(entry, "rebuild_command", model_id, allow_empty=True),
                eval_gate=_require_str(entry, "eval_gate", model_id),
                rollback_instructions=_require_str(entry, "rollback_instructions", model_id),
            )
        )
    return models


def metadata_warnings_for(model: ModelResource) -> list[str]:
    """Return explicit warnings for unpinned or unavailable provenance fields."""
    warnings: list[str] = []
    if not model.approved_revision:
        warnings.append("approved_revision is unpinned (empty)")
    elif model.provider == "huggingface" and not SHA1_RE.match(model.approved_revision.lower()):
        warnings.append(f"approved_revision {model.approved_revision!r} is not an immutable 40-hex commit SHA")
    if not model.expected_sha256:
        warnings.append("expected_sha256 has no pinned file hashes")
    if not model.license:
        warnings.append("license metadata is unavailable")
    return warnings


def parse_warm_models_defaults(warm_models_path: Path) -> dict[str, str]:
    """Extract os.getenv(MODEL_ENV_VAR, default) calls from docker/warm_models.py."""
    if not warm_models_path.is_file():
        return {}
    tree = ast.parse(warm_models_path.read_text(encoding="utf-8"), filename=str(warm_models_path))
    defaults: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_getenv = (
            (isinstance(func, ast.Attribute) and func.attr == "getenv")
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        )
        if not is_getenv or len(node.args) < 2:
            continue
        env_arg, default_arg = node.args[0], node.args[1]
        if (
            isinstance(env_arg, ast.Constant)
            and isinstance(env_arg.value, str)
            and env_arg.value in WARM_MODELS_ENV_VARS
            and isinstance(default_arg, ast.Constant)
            and isinstance(default_arg.value, str)
        ):
            defaults[env_arg.value] = default_arg.value
    return defaults


def audit_inventory(manifest_path: Path, repo_root: Path) -> dict[str, Any]:
    """Produce an offline provenance inventory and cross-check docker/warm_models.py."""
    models = load_manifest(manifest_path)
    warm_path = repo_root / WARM_MODELS_RELPATH
    warm_defaults = parse_warm_models_defaults(warm_path)

    drift: list[str] = []
    manifest_by_env = {m.env_var: m for m in models if m.env_var}

    if not warm_path.is_file():
        drift.append(f"Missing {WARM_MODELS_RELPATH.as_posix()} for default model ID cross-check")
    else:
        for env_var in sorted(WARM_MODELS_ENV_VARS):
            warm_val = warm_defaults.get(env_var)
            manifest_model = manifest_by_env.get(env_var)
            if warm_val is None:
                drift.append(f"{WARM_MODELS_RELPATH.as_posix()} is missing default for {env_var}")
            elif manifest_model is None:
                drift.append(f"Manifest is missing model entry for {env_var} (default {warm_val!r})")
            elif manifest_model.default_id != warm_val:
                drift.append(
                    f"Default mismatch for {env_var}: warm_models.py={warm_val!r}, "
                    f"manifest={manifest_model.default_id!r}"
                )

    entries: list[dict[str, Any]] = []
    for model in models:
        entry = asdict(model)
        entry["rebuilds_indexes"] = list(model.rebuilds_indexes)
        entry["sha256_count"] = len(model.expected_sha256)
        entry["metadata_warnings"] = metadata_warnings_for(model)
        entries.append(entry)

    return {
        "command": "inventory",
        "manifest": str(manifest_path),
        "model_count": len(models),
        "warm_models_defaults": warm_defaults,
        "warm_models_drift": drift,
        "has_metadata_warnings": any(bool(e["metadata_warnings"]) for e in entries),
        "models": entries,
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(HASH_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_expected_hashes(model_dir: Path, expected_sha256: dict[str, str]) -> tuple[list[str], list[str]]:
    """Return (verified_files, drift_messages)."""
    verified: list[str] = []
    drifts: list[str] = []
    for rel_name, expected in sorted(expected_sha256.items()):
        target = model_dir / rel_name
        if not target.is_file():
            drifts.append(f"missing expected file: {rel_name}")
            continue
        actual = _sha256_file(target)
        if actual != expected:
            drifts.append(f"SHA-256 mismatch for {rel_name}: expected {expected}, got {actual}")
        else:
            verified.append(rel_name)
    return verified, drifts


def _locate_hf_cache(model: ModelResource, cache_dir: Path) -> tuple[Path | None, list[str], Path | None]:
    """Locate a Hugging Face snapshot dir or flat cache dir.

    Returns (active_dir, found_revisions, flat_dir).
    """
    hub_name = f"models--{model.repo.replace('/', '--')}"
    for base in (cache_dir / hub_name, cache_dir / "hub" / hub_name):
        snapshots_dir = base / "snapshots"
        if snapshots_dir.is_dir():
            revs = sorted(p.name for p in snapshots_dir.iterdir() if p.is_dir())
            if model.approved_revision:
                candidate = snapshots_dir / model.approved_revision
                if candidate.is_dir():
                    return candidate, revs, None
                return None, revs, None
            if revs:
                return snapshots_dir / revs[0], revs, None
    flat_dir = cache_dir / model.id
    if flat_dir.is_dir():
        return None, [], flat_dir
    return None, [], None


def _locate_spacy_cache(model: ModelResource, cache_dir: Path) -> tuple[Path | None, list[str]]:
    """Locate a local spaCy model directory and detect version mismatches."""
    found_versions: list[str] = []
    candidates: list[Path] = []
    prefixes = [model.id]
    if model.package and model.package != model.id:
        prefixes.append(model.package)

    if model.approved_revision:
        for prefix in prefixes:
            for exact in (
                cache_dir / f"{prefix}-{model.approved_revision}",
                cache_dir / prefix / model.approved_revision,
            ):
                if exact.is_dir():
                    candidates.append(exact)
    for prefix in prefixes:
        plain = cache_dir / prefix
        if plain.is_dir():
            candidates.append(plain)

    # Discover versioned sibling directories for mismatch reporting.
    if cache_dir.is_dir():
        for entry in sorted(cache_dir.iterdir()):
            if not entry.is_dir():
                continue
            for prefix in prefixes:
                if entry.name.startswith(f"{prefix}-"):
                    ver = entry.name[len(prefix) + 1 :]
                    if ver:
                        found_versions.append(ver)

    for candidate in candidates:
        meta_path = candidate / "meta.json"
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                ver = meta.get("version")
                if isinstance(ver, str) and ver.strip():
                    if ver.strip() not in found_versions:
                        found_versions.append(ver.strip())
                    if model.approved_revision and ver.strip() != model.approved_revision:
                        continue
            except (OSError, ValueError):
                pass
        return candidate, sorted(set(found_versions))
    return None, sorted(set(found_versions))


def verify_offline_cache(
    manifest_path: Path,
    cache_dir: Path,
    *,
    require_all: bool = False,
) -> dict[str, Any]:
    """Verify local cached model revisions and SHA-256 digests without any network access."""
    models = load_manifest(manifest_path)
    results: list[dict[str, Any]] = []
    failed = False

    for model in models:
        status = "missing_cache"
        resolved_path = ""
        found_revisions: list[str] = []
        verified_files: list[str] = []
        details: list[str] = []

        if model.provider == "huggingface":
            snap_dir, found_revisions, flat_dir = _locate_hf_cache(model, cache_dir)
            if snap_dir is not None:
                resolved_path = str(snap_dir)
                if model.expected_sha256:
                    verified_files, drifts = _verify_expected_hashes(snap_dir, model.expected_sha256)
                    if drifts:
                        status = "hash_drift"
                        details.extend(drifts)
                    elif model.approved_revision:
                        status = "verified"
                    else:
                        status = "unpinned_metadata"
                        details.append("approved_revision is unpinned; hashes matched snapshot files")
                else:
                    status = "unpinned_metadata"
                    details.append("expected_sha256 has no pinned file hashes")
            elif model.approved_revision and found_revisions:
                status = "revision_mismatch"
                details.append(
                    f"approved_revision is {model.approved_revision!r}, found snapshot(s): {found_revisions}"
                )
            elif flat_dir is not None:
                resolved_path = str(flat_dir)
                if model.expected_sha256:
                    verified_files, drifts = _verify_expected_hashes(flat_dir, model.expected_sha256)
                    if drifts:
                        status = "hash_drift"
                        details.extend(drifts)
                    elif model.approved_revision:
                        status = "verified"
                        details.append("verified in flat cache layout (no hub snapshot revision directory)")
                    else:
                        status = "unpinned_metadata"
                        details.append("approved_revision is unpinned; hashes matched flat cache files")
                else:
                    status = "unpinned_metadata"
                    details.append("expected_sha256 has no pinned file hashes")
            else:
                status = "missing_cache"
                details.append(f"model cache not found under {cache_dir}")
        else:
            spacy_dir, found_revisions = _locate_spacy_cache(model, cache_dir)
            if spacy_dir is not None:
                resolved_path = str(spacy_dir)
                if model.expected_sha256:
                    verified_files, drifts = _verify_expected_hashes(spacy_dir, model.expected_sha256)
                    if drifts:
                        status = "hash_drift"
                        details.extend(drifts)
                    elif model.approved_revision:
                        status = "verified"
                    else:
                        status = "unpinned_metadata"
                        details.append("approved_revision is unpinned; hashes matched local files")
                else:
                    status = "unpinned_metadata"
                    details.append("expected_sha256 has no pinned file hashes")
            elif model.approved_revision and found_revisions:
                status = "revision_mismatch"
                details.append(
                    f"approved_revision is {model.approved_revision!r}, found version(s): {found_revisions}"
                )
            else:
                status = "missing_cache"
                details.append(f"model cache not found under {cache_dir}")

        if status in {"hash_drift", "revision_mismatch"}:
            failed = True
        elif status == "missing_cache" and require_all:
            failed = True

        results.append(
            {
                "id": model.id,
                "provider": model.provider,
                "repo": model.repo,
                "approved_revision": model.approved_revision,
                "status": status,
                "cache_path": resolved_path,
                "found_revisions": found_revisions,
                "verified_files": verified_files,
                "details": details,
                "metadata_warnings": metadata_warnings_for(model),
            }
        )

    return {
        "command": "verify-cache",
        "manifest": str(manifest_path),
        "cache_dir": str(cache_dir),
        "require_all": require_all,
        "failed": failed,
        "models": results,
    }


def _default_json_fetcher(url: str, timeout: int) -> Any:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS metadata URL: {url!r}")
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "CTIParsor-nlp-models-check/1.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read().decode("utf-8")
    return json.loads(payload)


def _extract_hf_license(payload: dict[str, Any]) -> str:
    card_data = payload.get("cardData")
    if isinstance(card_data, dict):
        lic = card_data.get("license")
        if isinstance(lic, str) and lic.strip():
            return lic.strip()
        if isinstance(lic, list):
            parts = [str(item).strip() for item in lic if str(item).strip()]
            if parts:
                return ", ".join(parts)
    return ""


def _find_spacy_release(model: ModelResource, payload: Any) -> tuple[str, str]:
    """Return (upstream_version, tag_name) for the newest non-prerelease release of model.id."""
    if not isinstance(payload, list):
        return "", ""
    prefix = f"{model.id}-"
    for item in payload:
        if not isinstance(item, dict):
            continue
        if item.get("draft") or item.get("prerelease"):
            continue
        tag = item.get("tag_name")
        if isinstance(tag, str) and tag.startswith(prefix):
            version = tag[len(prefix) :].strip()
            if version:
                return version, tag
    return "", ""


def check_upstream_updates(
    manifest_path: Path,
    *,
    offline: bool = False,
    timeout: int = 15,
    fetcher: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """Check lightweight upstream JSON metadata without downloading weights or mutating files."""
    models = load_manifest(manifest_path)
    reason = _offline_reason(offline)
    if reason is not None:
        return {
            "command": "check-updates",
            "manifest": str(manifest_path),
            "offline": True,
            "offline_reason": reason,
            "source_errors": False,
            "models": [
                {
                    "id": model.id,
                    "provider": model.provider,
                    "repo": model.repo,
                    "approved_revision": model.approved_revision,
                    "status": "skipped_offline",
                    "reason": f"Network checks disabled ({reason})",
                    "metadata_warnings": metadata_warnings_for(model),
                }
                for model in models
            ],
        }

    fetch = fetcher or _default_json_fetcher
    spacy_cache: dict[str, Any] = {}
    spacy_errors: dict[str, Exception] = {}
    results: list[dict[str, Any]] = []
    source_errors = False

    for model in models:
        upstream_url = (
            f"https://huggingface.co/api/models/{model.repo}"
            if model.provider == "huggingface"
            else f"https://api.github.com/repos/{model.repo}/releases?per_page=30"
        )
        upstream_revision = ""
        upstream_tag = ""
        upstream_license = ""
        error_msg = ""

        try:
            if model.provider == "huggingface":
                payload = fetch(upstream_url, timeout)
                if not isinstance(payload, dict):
                    payload = {}
                raw_sha = payload.get("sha")
                if isinstance(raw_sha, str) and raw_sha.strip():
                    upstream_revision = raw_sha.strip()
                upstream_license = _extract_hf_license(payload)
            else:
                if upstream_url in spacy_errors:
                    raise spacy_errors[upstream_url]
                if upstream_url not in spacy_cache:
                    try:
                        spacy_cache[upstream_url] = fetch(upstream_url, timeout)
                    except (urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError) as exc:
                        spacy_errors[upstream_url] = exc
                        raise
                upstream_revision, upstream_tag = _find_spacy_release(model, spacy_cache[upstream_url])
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError) as exc:
            error_msg = f"{type(exc).__name__}: {exc}"
            source_errors = True
            results.append(
                {
                    "id": model.id,
                    "provider": model.provider,
                    "repo": model.repo,
                    "upstream_url": upstream_url,
                    "approved_revision": model.approved_revision,
                    "status": "source_unavailable",
                    "error": error_msg,
                    "metadata_warnings": metadata_warnings_for(model),
                }
            )
            continue

        if not upstream_revision:
            results.append(
                {
                    "id": model.id,
                    "provider": model.provider,
                    "repo": model.repo,
                    "upstream_url": upstream_url,
                    "approved_revision": model.approved_revision,
                    "upstream_license": upstream_license,
                    "status": "metadata_unavailable",
                    "reason": "Upstream JSON payload did not contain the expected revision or release tag",
                    "metadata_warnings": metadata_warnings_for(model),
                }
            )
            continue

        license_changed = bool(
            model.license and upstream_license and model.license.strip().lower() != upstream_license.strip().lower()
        )
        matches_approved = bool(model.approved_revision) and (
            model.approved_revision == upstream_revision
            or (bool(upstream_tag) and model.approved_revision == upstream_tag)
        )

        if matches_approved and not license_changed:
            entry: dict[str, Any] = {
                "id": model.id,
                "provider": model.provider,
                "repo": model.repo,
                "upstream_url": upstream_url,
                "approved_revision": model.approved_revision,
                "upstream_revision": upstream_revision,
                "upstream_tag": upstream_tag,
                "approved_license": model.license,
                "upstream_license": upstream_license,
                "license_changed": False,
                "status": "up_to_date",
                "metadata_warnings": metadata_warnings_for(model),
            }
        else:
            if license_changed and matches_approved:
                reason_text = (
                    f"License changed upstream ({model.license!r} -> {upstream_license!r}) "
                    "at the approved revision"
                )
            elif not model.approved_revision:
                reason_text = "approved_revision is unpinned; review upstream revision before locking"
            else:
                reason_text = (
                    f"Upstream revision differs from approved ({model.approved_revision!r} -> {upstream_revision!r})"
                )
            entry = {
                "id": model.id,
                "provider": model.provider,
                "repo": model.repo,
                "upstream_url": upstream_url,
                "approved_revision": model.approved_revision,
                "upstream_revision": upstream_revision,
                "upstream_tag": upstream_tag,
                "approved_license": model.license,
                "upstream_license": upstream_license,
                "license_changed": license_changed,
                "status": "update_available",
                "reason": reason_text,
                "rebuilds_indexes": list(model.rebuilds_indexes),
                "rebuild_command": model.rebuild_command,
                "rollback_instructions": model.rollback_instructions,
                "eval_gate": model.eval_gate,
                "metadata_warnings": metadata_warnings_for(model),
            }
        results.append(entry)

    return {
        "command": "check-updates",
        "manifest": str(manifest_path),
        "offline": False,
        "source_errors": source_errors,
        "models": results,
    }


def _md_cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    """Render any subcommand report as a concise Markdown summary."""
    command = report.get("command")
    lines: list[str] = []

    if command == "inventory":
        lines.append("## NLP Model Inventory")
        lines.append("")
        lines.append(f"Manifest: `{report['manifest']}` ({report['model_count']} models)")
        lines.append("")
        drift: list[str] = report.get("warm_models_drift", [])
        if drift:
            lines.append("### Drift vs `docker/warm_models.py`")
            lines.append("")
            for item in drift:
                lines.append(f"- {item}")
            lines.append("")
        else:
            lines.append("Cross-check with `docker/warm_models.py`: OK (no default model ID drift).")
            lines.append("")
        lines.append(
            "| Model | Provider | Source | Default | Approved revision | License | SHA-256 | Eval gate | Warnings |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for m in report["models"]:
            rev = f"`{m['approved_revision']}`" if m["approved_revision"] else "*(unpinned)*"
            lic = m["license"] or "*(unavailable)*"
            default_col = "yes" if m["enabled_by_default"] else "no"
            warns = "; ".join(m["metadata_warnings"]) if m["metadata_warnings"] else "none"
            lines.append(
                f"| `{_md_cell(m['id'])}` | `{_md_cell(m['provider'])}` | `{_md_cell(m['repo'])}` "
                f"| {default_col} | {rev} | {_md_cell(lic)} | {m['sha256_count']} "
                f"| {_md_cell(m['eval_gate'])} | {_md_cell(warns)} |"
            )
        lines.append("")
        lines.append("### Indexes, rebuild commands, and rollback")
        lines.append("")
        for m in report["models"]:
            lines.append(f"- **`{m['id']}`** — {m['usage']}")
            if m["rebuilds_indexes"]:
                idx_list = ", ".join(f"`{p}`" for p in m["rebuilds_indexes"])
                lines.append(f"  - Rebuilds indexes: {idx_list}")
            if m["rebuild_command"]:
                lines.append(f"  - Rebuild command: `{m['rebuild_command']}`")
            lines.append(f"  - Eval gate: {m['eval_gate']}")
            lines.append(f"  - Rollback: {m['rollback_instructions']}")
        lines.append("")
    elif command == "verify-cache":
        lines.append("## NLP Model Offline Cache Verification")
        lines.append("")
        lines.append(f"Cache directory: `{report['cache_dir']}`")
        lines.append("")
        lines.append("| Model | Status | Approved revision | Verified files | Details |")
        lines.append("| --- | --- | --- | --- | --- |")
        for m in report["models"]:
            rev = f"`{m['approved_revision']}`" if m["approved_revision"] else "*(unpinned)*"
            details = "; ".join(m["details"]) if m["details"] else "ok"
            lines.append(
                f"| `{_md_cell(m['id'])}` | `{_md_cell(m['status'])}` | {rev} "
                f"| {len(m['verified_files'])} | {_md_cell(details)} |"
            )
        lines.append("")
    elif command == "check-updates":
        lines.append("## NLP Model Upstream Update Check")
        lines.append("")
        if report.get("offline"):
            lines.append(f"Skipped offline (`{report.get('offline_reason', '')}`): no network calls were made.")
            lines.append("")
        lines.append("| Model | Status | Approved | Upstream | License change | Eval gate | Notes |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for m in report["models"]:
            approved = f"`{m['approved_revision']}`" if m.get("approved_revision") else "*(unpinned)*"
            upstream = f"`{m['upstream_revision']}`" if m.get("upstream_revision") else "*(unavailable)*"
            lic_change = "yes" if m.get("license_changed") else "no"
            gate = m.get("eval_gate", "-")
            note = m.get("error") or m.get("reason") or "ok"
            lines.append(
                f"| `{_md_cell(m['id'])}` | `{_md_cell(m['status'])}` | {approved} | {upstream} "
                f"| {lic_change} | {_md_cell(gate)} | {_md_cell(note)} |"
            )
        updates = [m for m in report["models"] if m["status"] == "update_available"]
        if updates:
            lines.append("")
            lines.append("### Required actions before adopting updates")
            lines.append("")
            for m in updates:
                lines.append(f"- **`{m['id']}`**: gate `{m['eval_gate']}`")
                if m.get("rebuilds_indexes"):
                    idx_list = ", ".join(f"`{p}`" for p in m["rebuilds_indexes"])
                    lines.append(f"  - Rebuilds indexes: {idx_list}")
                if m.get("rebuild_command"):
                    lines.append(f"  - Rebuild command: `{m['rebuild_command']}`")
                lines.append(f"  - Rollback: {m['rollback_instructions']}")
        lines.append("")
    return "\n".join(lines)


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Path to requirements/nlp-models.toml",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root for docker/warm_models.py cross-check",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown report to stdout")
    parser.add_argument(
        "--summary-out",
        type=Path,
        help="Append Markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY)",
    )


def _emit_report(report: dict[str, Any], args: argparse.Namespace) -> None:
    markdown = render_markdown(report)
    if args.summary_out is not None:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_out.open("a", encoding="utf-8") as fh:
            fh.write(markdown)
            if not markdown.endswith("\n"):
                fh.write("\n")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(markdown, end="" if markdown.endswith("\n") else "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    inv = subparsers.add_parser("inventory", help="Audit manifest and docker/warm_models.py offline")
    _add_common_flags(inv)
    inv.add_argument("--offline", action="store_true", help="Accepted for explicit offline invocation")

    ver = subparsers.add_parser("verify-cache", help="Verify cached revisions and SHA-256 hashes offline")
    _add_common_flags(ver)
    ver.add_argument(
        "--cache-dir",
        type=Path,
        required=True,
        help="Local cache directory (Hugging Face hub cache or flat layout)",
    )
    ver.add_argument(
        "--require-all",
        action="store_true",
        help="Fail when any manifest model is absent from the local cache",
    )

    upd = subparsers.add_parser("check-updates", help="Read-only upstream metadata check")
    _add_common_flags(upd)
    upd.add_argument("--offline", action="store_true", help="Skip all network calls and report skipped_offline")
    upd.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Exit 1 when any upstream source is unavailable",
    )
    upd.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit 1 when a pinned revision or a licence changed upstream",
    )
    upd.add_argument("--timeout", type=int, default=15, help="HTTP timeout in seconds (default: 15)")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "inventory":
            report = audit_inventory(args.manifest, args.repo_root)
            _emit_report(report, args)
            return 1 if report["warm_models_drift"] else 0
        if args.command == "verify-cache":
            report = verify_offline_cache(
                args.manifest,
                args.cache_dir,
                require_all=bool(args.require_all),
            )
            _emit_report(report, args)
            return 1 if report["failed"] else 0
        if args.command == "check-updates":
            report = check_upstream_updates(
                args.manifest,
                offline=bool(args.offline),
                timeout=int(args.timeout),
            )
            _emit_report(report, args)
            # An unpinned model is always "update_available": there is no approved revision to move from.
            drift = any(m["status"] == "update_available" and (m["approved_revision"] or m["license_changed"])
                        for m in report["models"])
            return 1 if (args.fail_on_error and report["source_errors"]) or (args.fail_on_drift and drift) else 0
    except ManifestError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
