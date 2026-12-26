"""Read-only multi-worker model inventory and admin-gated lifecycle guard (#699).

An API-level module flag cannot tell which models are actually loaded inside
separate worker processes: workers run independently, crash and restart with new
instance nonces, age out when their heartbeats stall, and share a single cache
directory subject to disk quotas.

This pure-stdlib module separates two responsibilities:

1. **Read-only inventory** (`build_worker_inventory`): combines per-worker
   heartbeats, shared cache entries, and disk quota status into a deterministic
   `WorkerInventorySnapshot`.  `loaded_models` is populated *only* when a
   worker's heartbeat is `"fresh"`; stale and restarted workers always report
   empty `loaded_models`.
2. **Lifecycle guard** (`evaluate_lifecycle_action`): evaluates `reload`,
   `pull`, and `evict` requests separately from inventory reads.  It enforces
   admin roles, locking (`lock_required=True`), provenance, disk quotas, and
   in-use eviction refusal, and always scopes decisions to
   `applies_to="new_runs_only"`.

No HTTP routes or `api/worker.py` behaviors are altered here.
"""
from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

INVENTORY_SCHEMA_VERSION = "ctiparsor-worker-models/1"
DEFAULT_HEARTBEAT_TTL_SECONDS = 60.0
LIFECYCLE_ACTIONS = frozenset({"reload", "pull", "evict"})
ADMIN_ROLES = frozenset({"admin"})
SENSITIVE_KEY_MARKERS = (
    "token",
    "secret",
    "password",
    "api_key",
    "credential",
    "authorization",
)
HEALTH_STATES = frozenset({"fresh", "stale", "restarted"})
APPLIES_TO_NEW_RUNS_ONLY = "new_runs_only"
_UNKNOWN_VERSION_MARKERS = frozenset({"", "unknown", "n/a", "none", "?", "null", "tbd"})
_CREDENTIAL_VALUE_MARKERS = (
    "token=",
    "secret=",
    "password=",
    "api_key=",
    "api-key=",
    "authorization:",
    "bearer ",
)


def _require_non_empty_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value.strip()


def _is_unknown_version(version: str) -> bool:
    return version.strip().lower() in _UNKNOWN_VERSION_MARKERS


def _validate_version(version: object, field_name: str = "version") -> str:
    if not isinstance(version, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = version.strip()
    if _is_unknown_version(cleaned):
        raise ValueError(f"{field_name} must be a known, non-blank version (got {version!r})")
    return cleaned


def _validate_non_negative_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


def _validate_finite_float(value: object, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field_name} must be a finite number")
    return result


def _contains_credential_pattern(value: str) -> bool:
    lowered = value.lower()
    if any(marker in lowered for marker in _CREDENTIAL_VALUE_MARKERS):
        return True
    if "://" in value:
        authority = value.split("://", 1)[1].split("/", 1)[0]
        if "@" in authority and ":" in authority.split("@", 1)[0]:
            return True
    return False


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    return any(marker in normalized for marker in SENSITIVE_KEY_MARKERS)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return sanitize_metadata(value)
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_value(item) for item in value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _normalize_str_tuple(values: Sequence[str], field_name: str, *, deduplicate: bool = False) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{field_name} must be a sequence of strings, not a single string")
    items: list[str] = []
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"{field_name} entries must be non-empty strings")
        cleaned = raw.strip()
        if deduplicate:
            if cleaned not in seen:
                seen.add(cleaned)
                items.append(cleaned)
        else:
            items.append(cleaned)
    return tuple(items)


def _split_model_spec(spec: str) -> tuple[str, str]:
    cleaned = spec.strip()
    if "@" not in cleaned:
        return cleaned, ""
    model_id, version = cleaned.rsplit("@", 1)
    return model_id.strip(), version.strip()


def sanitize_metadata(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of `mapping` with all sensitive keys stripped recursively.

    Keys matching any marker in `SENSITIVE_KEY_MARKERS` (case-insensitive, with
    hyphens normalized to underscores) are dropped at every nesting level so
    tokens, secrets, passwords, API keys, credentials, and authorization headers
    are never exposed in inventory snapshots or serialized reports.
    """
    if not isinstance(mapping, Mapping):
        raise ValueError("mapping must be a Mapping")
    sanitized: dict[str, Any] = {}
    for raw_key, raw_value in mapping.items():
        key = str(raw_key)
        if _is_sensitive_key(key):
            continue
        sanitized[key] = _sanitize_value(raw_value)
    return sanitized


@dataclass(frozen=True)
class ModelCacheEntry:
    """One model artifact stored in the shared worker cache directory."""

    model_id: str
    version: str
    cache_path: str
    size_bytes: int
    in_use_by_workers: tuple[str, ...]
    provenance: str

    def __post_init__(self) -> None:
        """Validate required fields, reject unknown versions, and block credentials."""
        model_id = _require_non_empty_str(self.model_id, "model_id")
        version = _validate_version(self.version, "version")
        cache_path = _require_non_empty_str(self.cache_path, "cache_path")
        if _contains_credential_pattern(cache_path):
            raise ValueError("cache_path must not contain embedded credentials")
        size_bytes = _validate_non_negative_int(self.size_bytes, "size_bytes")
        workers = tuple(sorted(_normalize_str_tuple(self.in_use_by_workers, "in_use_by_workers", deduplicate=True)))
        if not isinstance(self.provenance, str):
            raise ValueError("provenance must be a string")
        provenance = self.provenance.strip()
        if provenance and _contains_credential_pattern(provenance):
            raise ValueError("provenance must not contain embedded credentials")
        object.__setattr__(self, "model_id", model_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "cache_path", cache_path)
        object.__setattr__(self, "size_bytes", size_bytes)
        object.__setattr__(self, "in_use_by_workers", workers)
        object.__setattr__(self, "provenance", provenance)

    @property
    def model_key(self) -> str:
        """Return the canonical `model_id@version` identifier for this entry."""
        return f"{self.model_id}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        """Serialize this cache entry to a JSON-compatible dictionary."""
        return {
            "model_id": self.model_id,
            "version": self.version,
            "cache_path": self.cache_path,
            "size_bytes": self.size_bytes,
            "in_use_by_workers": list(self.in_use_by_workers),
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class WorkerHeartbeat:
    """Point-in-time model status reported directly by one worker process."""

    worker_id: str
    instance_nonce: str
    reported_at: float
    configured_models: tuple[str, ...]
    loaded_models: tuple[str, ...]
    active_job_ids: tuple[str, ...]
    extra_metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Validate heartbeat fields and strip sensitive metadata keys."""
        worker_id = _require_non_empty_str(self.worker_id, "worker_id")
        instance_nonce = _require_non_empty_str(self.instance_nonce, "instance_nonce")
        reported_at = _validate_finite_float(self.reported_at, "reported_at")
        configured = _normalize_str_tuple(self.configured_models, "configured_models", deduplicate=True)
        loaded = _normalize_str_tuple(self.loaded_models, "loaded_models", deduplicate=True)
        active_jobs = _normalize_str_tuple(self.active_job_ids, "active_job_ids", deduplicate=True)
        sanitized = sanitize_metadata(self.extra_metadata)
        object.__setattr__(self, "worker_id", worker_id)
        object.__setattr__(self, "instance_nonce", instance_nonce)
        object.__setattr__(self, "reported_at", reported_at)
        object.__setattr__(self, "configured_models", configured)
        object.__setattr__(self, "loaded_models", loaded)
        object.__setattr__(self, "active_job_ids", active_jobs)
        object.__setattr__(self, "extra_metadata", sanitized)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this worker heartbeat with sanitized metadata."""
        return {
            "worker_id": self.worker_id,
            "instance_nonce": self.instance_nonce,
            "reported_at": self.reported_at,
            "configured_models": list(self.configured_models),
            "loaded_models": list(self.loaded_models),
            "active_job_ids": list(self.active_job_ids),
            "extra_metadata": sanitize_metadata(self.extra_metadata),
        }


@dataclass(frozen=True)
class DiskQuotaStatus:
    """Filesystem space and quota status for the shared model cache root."""

    cache_root: str
    free_bytes: int
    total_bytes: int
    quota_bytes: int
    used_bytes: int

    def __post_init__(self) -> None:
        """Validate cache root and non-negative byte counts."""
        cache_root = _require_non_empty_str(self.cache_root, "cache_root")
        free_bytes = _validate_non_negative_int(self.free_bytes, "free_bytes")
        total_bytes = _validate_non_negative_int(self.total_bytes, "total_bytes")
        quota_bytes = _validate_non_negative_int(self.quota_bytes, "quota_bytes")
        used_bytes = _validate_non_negative_int(self.used_bytes, "used_bytes")
        object.__setattr__(self, "cache_root", cache_root)
        object.__setattr__(self, "free_bytes", free_bytes)
        object.__setattr__(self, "total_bytes", total_bytes)
        object.__setattr__(self, "quota_bytes", quota_bytes)
        object.__setattr__(self, "used_bytes", used_bytes)

    @property
    def disk_full(self) -> bool:
        """Return True when free space is exhausted or usage reached the quota."""
        return self.free_bytes <= 0 or self.used_bytes >= self.quota_bytes

    def to_dict(self) -> dict[str, Any]:
        """Serialize disk quota metrics including the derived `disk_full` flag."""
        return {
            "cache_root": self.cache_root,
            "free_bytes": self.free_bytes,
            "total_bytes": self.total_bytes,
            "quota_bytes": self.quota_bytes,
            "used_bytes": self.used_bytes,
            "disk_full": self.disk_full,
        }


@dataclass(frozen=True)
class WorkerModelStatus:
    """Evaluated inventory status for one worker in a snapshot."""

    worker_id: str
    health_state: str
    configured_models: tuple[str, ...]
    cached_models: tuple[str, ...]
    loaded_models: tuple[str, ...]
    unknown_versions: tuple[str, ...]
    restarted_detected: bool
    heartbeat_age_seconds: float
    warnings: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate health state and enforce empty `loaded_models` unless fresh."""
        worker_id = _require_non_empty_str(self.worker_id, "worker_id")
        if self.health_state not in HEALTH_STATES:
            raise ValueError(f"health_state must be one of {sorted(HEALTH_STATES)}")
        age = _validate_finite_float(self.heartbeat_age_seconds, "heartbeat_age_seconds")
        if age < 0:
            raise ValueError("heartbeat_age_seconds must be non-negative")
        configured = _normalize_str_tuple(self.configured_models, "configured_models", deduplicate=True)
        cached = _normalize_str_tuple(self.cached_models, "cached_models", deduplicate=True)
        loaded = _normalize_str_tuple(self.loaded_models, "loaded_models", deduplicate=True)
        unknown = _normalize_str_tuple(self.unknown_versions, "unknown_versions", deduplicate=True)
        warnings = _normalize_str_tuple(self.warnings, "warnings", deduplicate=False)
        if self.health_state != "fresh" and loaded:
            raise ValueError("loaded_models must be empty when health_state is not 'fresh'")
        object.__setattr__(self, "worker_id", worker_id)
        object.__setattr__(self, "heartbeat_age_seconds", age)
        object.__setattr__(self, "configured_models", configured)
        object.__setattr__(self, "cached_models", cached)
        object.__setattr__(self, "loaded_models", loaded)
        object.__setattr__(self, "unknown_versions", unknown)
        object.__setattr__(self, "warnings", warnings)
        object.__setattr__(self, "restarted_detected", bool(self.restarted_detected))

    def to_dict(self) -> dict[str, Any]:
        """Serialize this worker status to a JSON-compatible dictionary."""
        return {
            "worker_id": self.worker_id,
            "health_state": self.health_state,
            "configured_models": list(self.configured_models),
            "cached_models": list(self.cached_models),
            "loaded_models": list(self.loaded_models),
            "unknown_versions": list(self.unknown_versions),
            "restarted_detected": self.restarted_detected,
            "heartbeat_age_seconds": round(self.heartbeat_age_seconds, 3),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class LifecycleActionRequest:
    """Request to evaluate a mutating model lifecycle action (`reload`/`pull`/`evict`)."""

    action: str
    model_id: str
    version: str
    actor_id: str
    actor_role: str
    active_job_ids: tuple[str, ...]
    provenance: str
    estimated_bytes: int = 0

    def __post_init__(self) -> None:
        """Validate byte estimate type and normalize `active_job_ids`."""
        estimated = _validate_non_negative_int(self.estimated_bytes, "estimated_bytes")
        active_jobs = tuple(str(job_id).strip() for job_id in self.active_job_ids if str(job_id).strip())
        object.__setattr__(self, "estimated_bytes", estimated)
        object.__setattr__(self, "active_job_ids", active_jobs)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this request, redacting credential-bearing provenance if present."""
        provenance = self.provenance.strip() if isinstance(self.provenance, str) else ""
        safe_provenance = "<redacted>" if provenance and _contains_credential_pattern(provenance) else provenance
        return {
            "action": self.action,
            "model_id": self.model_id,
            "version": self.version,
            "actor_id": self.actor_id,
            "actor_role": self.actor_role,
            "active_job_ids": list(self.active_job_ids),
            "provenance": safe_provenance,
            "estimated_bytes": self.estimated_bytes,
        }


@dataclass(frozen=True)
class LifecycleActionDecision:
    """Structured decision produced by `evaluate_lifecycle_action`."""

    allowed: bool
    action: str
    applies_to: str
    reason: str
    lock_required: bool
    warnings: tuple[str, ...]

    def __post_init__(self) -> None:
        """Enforce allowed actions, required locking, and new-runs-only scope."""
        if self.action not in LIFECYCLE_ACTIONS:
            raise ValueError(f"action must be one of {sorted(LIFECYCLE_ACTIONS)}")
        if self.applies_to != APPLIES_TO_NEW_RUNS_ONLY:
            raise ValueError(f"applies_to must always be {APPLIES_TO_NEW_RUNS_ONLY!r}")
        if not self.lock_required:
            raise ValueError("lock_required must always be True for lifecycle actions")
        reason = _require_non_empty_str(self.reason, "reason")
        warnings = _normalize_str_tuple(self.warnings, "warnings", deduplicate=False)
        object.__setattr__(self, "allowed", bool(self.allowed))
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "warnings", warnings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this lifecycle decision to a JSON-compatible dictionary."""
        return {
            "allowed": self.allowed,
            "action": self.action,
            "applies_to": self.applies_to,
            "reason": self.reason,
            "lock_required": self.lock_required,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class WorkerInventorySnapshot:
    """Complete read-only inventory snapshot across workers, shared cache, and disk."""

    schema_version: str
    evaluated_at: float
    workers: tuple[WorkerModelStatus, ...]
    shared_cache: tuple[ModelCacheEntry, ...]
    disk_status: DiskQuotaStatus
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full snapshot to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluated_at": self.evaluated_at,
            "workers": [worker.to_dict() for worker in self.workers],
            "shared_cache": [entry.to_dict() for entry in self.shared_cache],
            "disk_status": self.disk_status.to_dict(),
            "warnings": list(self.warnings),
        }


def build_worker_inventory(
    heartbeats: Sequence[WorkerHeartbeat],
    shared_cache: Sequence[ModelCacheEntry],
    disk_status: DiskQuotaStatus,
    *,
    now_epoch: float,
    heartbeat_ttl_seconds: float = DEFAULT_HEARTBEAT_TTL_SECONDS,
    previous_nonces: Mapping[str, str] | None = None,
) -> WorkerInventorySnapshot:
    """Build a read-only multi-worker model inventory snapshot.

    Parameters
    ----------
    heartbeats:
        Latest heartbeat reported by each worker process. Duplicate
        `worker_id` entries raise `ValueError`.
    shared_cache:
        Entries present in the shared model cache directory.
    disk_status:
        Current free space and quota accounting for the cache root.
    now_epoch:
        Evaluation timestamp (Unix epoch seconds).
    heartbeat_ttl_seconds:
        Maximum heartbeat age considered fresh; must be strictly positive.
    previous_nonces:
        Optional mapping of `worker_id -> instance_nonce` from the previous
        poll. A differing nonce flags `restarted_detected=True` and sets
        `health_state="restarted"` (unless the heartbeat is already stale).

    Returns
    -------
    WorkerInventorySnapshot
        Deterministic snapshot with `loaded_models` populated only for workers
        whose `health_state` is `"fresh"`.
    """
    now = _validate_finite_float(now_epoch, "now_epoch")
    ttl = _validate_finite_float(heartbeat_ttl_seconds, "heartbeat_ttl_seconds")
    if ttl <= 0:
        raise ValueError("heartbeat_ttl_seconds must be strictly positive")

    seen_workers: set[str] = set()
    for hb in heartbeats:
        if hb.worker_id in seen_workers:
            raise ValueError(f"duplicate worker_id in heartbeats: {hb.worker_id}")
        seen_workers.add(hb.worker_id)

    cache_entries = tuple(sorted(shared_cache, key=lambda entry: (entry.model_id, entry.version)))
    cache_keys = {entry.model_key for entry in cache_entries}
    snapshot_warnings: list[str] = []

    if disk_status.disk_full:
        snapshot_warnings.append(
            f"disk full or quota reached under {disk_status.cache_root}: "
            f"free_bytes={disk_status.free_bytes}, used_bytes={disk_status.used_bytes}, "
            f"quota_bytes={disk_status.quota_bytes}"
        )

    total_cached_bytes = sum(entry.size_bytes for entry in cache_entries)
    if total_cached_bytes > disk_status.quota_bytes:
        snapshot_warnings.append(
            f"shared cache entries total {total_cached_bytes} bytes, "
            f"exceeding quota_bytes={disk_status.quota_bytes}"
        )

    worker_statuses: list[WorkerModelStatus] = []
    hb_by_id = {hb.worker_id: hb for hb in heartbeats}
    for hb in sorted(heartbeats, key=lambda item: item.worker_id):
        worker_warnings: list[str] = []
        raw_age = now - hb.reported_at
        if raw_age < 0:
            age = 0.0
            worker_warnings.append(
                f"clock skew detected: heartbeat reported {abs(raw_age):.1f}s in the future"
            )
        else:
            age = raw_age

        prev_nonce = previous_nonces.get(hb.worker_id) if previous_nonces else None
        restarted_detected = prev_nonce is not None and prev_nonce != hb.instance_nonce
        is_stale = age > ttl

        if is_stale:
            health_state = "stale"
            worker_warnings.append(
                f"stale heartbeat ({age:.1f}s > ttl {ttl:.1f}s): loaded_models cleared"
            )
            if restarted_detected:
                worker_warnings.append(
                    f"worker restart detected (nonce changed from {prev_nonce} to {hb.instance_nonce})"
                )
        elif restarted_detected:
            health_state = "restarted"
            worker_warnings.append(
                f"worker restart detected (nonce changed from {prev_nonce} to {hb.instance_nonce}): "
                "loaded_models cleared until next steady-state fresh heartbeat"
            )
        else:
            health_state = "fresh"

        unknown_versions: list[str] = []
        cached_models: list[str] = []
        seen_unknown: set[str] = set()
        seen_cached: set[str] = set()

        for spec in (*hb.configured_models, *hb.loaded_models):
            _, version = _split_model_spec(spec)
            if _is_unknown_version(version):
                if spec not in seen_unknown:
                    seen_unknown.add(spec)
                    unknown_versions.append(spec)
                continue
            if spec in cache_keys:
                if spec not in seen_cached:
                    seen_cached.add(spec)
                    cached_models.append(spec)

        for spec in unknown_versions:
            worker_warnings.append(f"unknown or missing model version reported: {spec}")

        for spec in hb.configured_models:
            _, version = _split_model_spec(spec)
            if not _is_unknown_version(version) and spec not in cache_keys:
                worker_warnings.append(f"configured model not found in shared cache: {spec}")

        loaded_models = hb.loaded_models if health_state == "fresh" else ()
        status = WorkerModelStatus(
            worker_id=hb.worker_id,
            health_state=health_state,
            configured_models=hb.configured_models,
            cached_models=tuple(sorted(cached_models)),
            loaded_models=loaded_models,
            unknown_versions=tuple(unknown_versions),
            restarted_detected=restarted_detected,
            heartbeat_age_seconds=age,
            warnings=tuple(worker_warnings),
        )
        worker_statuses.append(status)
        for warning in worker_warnings:
            snapshot_warnings.append(f"{hb.worker_id}: {warning}")

    status_by_id = {status.worker_id: status for status in worker_statuses}
    for entry in cache_entries:
        for worker_id in entry.in_use_by_workers:
            if worker_id not in hb_by_id:
                snapshot_warnings.append(
                    f"shared cache entry {entry.model_key} lists unknown worker {worker_id} as in-use"
                )
            elif status_by_id[worker_id].health_state == "stale":
                snapshot_warnings.append(
                    f"shared cache entry {entry.model_key} remains pinned by stale worker {worker_id}"
                )

    return WorkerInventorySnapshot(
        schema_version=INVENTORY_SCHEMA_VERSION,
        evaluated_at=now,
        workers=tuple(worker_statuses),
        shared_cache=cache_entries,
        disk_status=disk_status,
        warnings=tuple(snapshot_warnings),
    )


def evaluate_lifecycle_action(
    request: LifecycleActionRequest,
    shared_cache: Sequence[ModelCacheEntry],
    disk_status: DiskQuotaStatus,
) -> LifecycleActionDecision:
    """Evaluate a mutating lifecycle request (`reload`, `pull`, or `evict`).

    Read-only inventory checks never call this function.  Malformed structural
    inputs (`action`, blank identifiers, or unknown `version`) raise
    `ValueError`.  Policy denials (non-admin role, in-use eviction, missing or
    credential-bearing provenance, disk full, or quota overflow) return
    `LifecycleActionDecision(allowed=False, ...)`.  All decisions enforce
    `lock_required=True` and `applies_to="new_runs_only"`.
    """
    action = request.action.strip().lower() if isinstance(request.action, str) else ""
    if action not in LIFECYCLE_ACTIONS:
        raise ValueError(f"unsupported lifecycle action {request.action!r}; expected {sorted(LIFECYCLE_ACTIONS)}")
    model_id = _require_non_empty_str(request.model_id, "model_id")
    version = _validate_version(request.version, "version")
    _require_non_empty_str(request.actor_id, "actor_id")
    actor_role = _require_non_empty_str(request.actor_role, "actor_role")

    warnings: list[str] = []
    if request.active_job_ids:
        warnings.append(
            f"active jobs ({', '.join(request.active_job_ids)}) keep their current models; "
            f"action applies to {APPLIES_TO_NEW_RUNS_ONLY}"
        )

    if actor_role.lower() not in ADMIN_ROLES:
        return LifecycleActionDecision(
            allowed=False,
            action=action,
            applies_to=APPLIES_TO_NEW_RUNS_ONLY,
            reason=f"role '{actor_role}' is not authorized for '{action}'; admin role required",
            lock_required=True,
            warnings=tuple(warnings),
        )

    model_key = f"{model_id}@{version}"
    cache_index = {entry.model_key: entry for entry in shared_cache}

    if action == "evict":
        entry = cache_index.get(model_key)
        if entry is None:
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=f"evict refused: {model_key} is not present in shared cache",
                lock_required=True,
                warnings=tuple(warnings),
            )
        if entry.in_use_by_workers:
            workers = ", ".join(entry.in_use_by_workers)
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=f"evict refused: {model_key} is still in use by workers: {workers}",
                lock_required=True,
                warnings=tuple(warnings),
            )
        return LifecycleActionDecision(
            allowed=True,
            action=action,
            applies_to=APPLIES_TO_NEW_RUNS_ONLY,
            reason=f"evict allowed for unused model {model_key} under cache lock",
            lock_required=True,
            warnings=tuple(warnings),
        )

    if action == "pull":
        provenance = request.provenance.strip() if isinstance(request.provenance, str) else ""
        if not provenance:
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=f"pull refused: provenance is required for {model_key}",
                lock_required=True,
                warnings=tuple(warnings),
            )
        if _contains_credential_pattern(provenance):
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=f"pull refused: provenance for {model_key} must not contain embedded credentials",
                lock_required=True,
                warnings=tuple(warnings),
            )
        if disk_status.disk_full:
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=f"pull refused: disk is full or quota reached under {disk_status.cache_root}",
                lock_required=True,
                warnings=tuple(warnings),
            )
        projected_used = disk_status.used_bytes + request.estimated_bytes
        if projected_used > disk_status.quota_bytes:
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=(
                    f"pull refused: projected usage {projected_used} bytes exceeds "
                    f"quota_bytes={disk_status.quota_bytes}"
                ),
                lock_required=True,
                warnings=tuple(warnings),
            )
        if request.estimated_bytes > disk_status.free_bytes:
            return LifecycleActionDecision(
                allowed=False,
                action=action,
                applies_to=APPLIES_TO_NEW_RUNS_ONLY,
                reason=(
                    f"pull refused: estimated_bytes={request.estimated_bytes} exceeds "
                    f"free_bytes={disk_status.free_bytes}"
                ),
                lock_required=True,
                warnings=tuple(warnings),
            )
        return LifecycleActionDecision(
            allowed=True,
            action=action,
            applies_to=APPLIES_TO_NEW_RUNS_ONLY,
            reason=f"pull allowed for {model_key} with verified provenance under cache lock",
            lock_required=True,
            warnings=tuple(warnings),
        )

    # action == "reload"
    if model_key not in cache_index:
        return LifecycleActionDecision(
            allowed=False,
            action=action,
            applies_to=APPLIES_TO_NEW_RUNS_ONLY,
            reason=f"reload refused: {model_key} is not present in shared cache",
            lock_required=True,
            warnings=tuple(warnings),
        )
    return LifecycleActionDecision(
        allowed=True,
        action=action,
        applies_to=APPLIES_TO_NEW_RUNS_ONLY,
        reason=f"reload allowed for cached model {model_key} under cache lock",
        lock_required=True,
        warnings=tuple(warnings),
    )


def default_demo_inventory() -> WorkerInventorySnapshot:
    """Return a deterministic demo snapshot covering all #699 edge cases.

    Includes one fresh worker (with a sensitive metadata key stripped), one
    stale worker (whose claimed `loaded_models` are cleared), one restarted
    worker (nonce changed, unknown model version reported), a shared cache, and
    a disk-full / over-quota status.
    """
    now_epoch = 1_766_700_000.0
    shared_cache = (
        ModelCacheEntry(
            model_id="gliner-cti",
            version="1.2.0",
            cache_path="/var/lib/ctiparsor/models/gliner-cti/1.2.0",
            size_bytes=2_400_000_000,
            in_use_by_workers=("worker-a", "worker-b"),
            provenance="hf:knowledgator/gliner-cti@1.2.0",
        ),
        ModelCacheEntry(
            model_id="bge-small",
            version="1.5.0",
            cache_path="/var/lib/ctiparsor/models/bge-small/1.5.0",
            size_bytes=133_000_000,
            in_use_by_workers=("worker-a",),
            provenance="hf:BAAI/bge-small-en-v1.5@1.5.0",
        ),
        ModelCacheEntry(
            model_id="legacy-ner",
            version="0.9.0",
            cache_path="/var/lib/ctiparsor/models/legacy-ner/0.9.0",
            size_bytes=620_000_000,
            in_use_by_workers=(),
            provenance="local:archive/legacy-ner-0.9.0",
        ),
    )
    disk_status = DiskQuotaStatus(
        cache_root="/var/lib/ctiparsor/models",
        free_bytes=0,
        total_bytes=20_000_000_000,
        quota_bytes=3_000_000_000,
        used_bytes=3_153_000_000,
    )
    heartbeats = (
        WorkerHeartbeat(
            worker_id="worker-a",
            instance_nonce="nonce-a-v1",
            reported_at=now_epoch - 12.0,
            configured_models=("gliner-cti@1.2.0", "bge-small@1.5.0"),
            loaded_models=("gliner-cti@1.2.0", "bge-small@1.5.0"),
            active_job_ids=("job-101",),
            extra_metadata={
                "queue": "default",
                "api_token": "redacted-sample",
                "nested": {"secret_note": "redacted-sample", "region": "eu-west"},
            },
        ),
        WorkerHeartbeat(
            worker_id="worker-b",
            instance_nonce="nonce-b-v1",
            reported_at=now_epoch - 145.0,
            configured_models=("gliner-cti@1.2.0",),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=(),
            extra_metadata={"queue": "batch", "password": "redacted-sample"},
        ),
        WorkerHeartbeat(
            worker_id="worker-c",
            instance_nonce="nonce-c-v2",
            reported_at=now_epoch - 8.0,
            configured_models=("gliner-cti@1.2.0", "custom-ner@unknown"),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=(),
            extra_metadata={"queue": "default"},
        ),
    )
    previous_nonces = {
        "worker-a": "nonce-a-v1",
        "worker-b": "nonce-b-v1",
        "worker-c": "nonce-c-v1",
    }
    return build_worker_inventory(
        heartbeats,
        shared_cache,
        disk_status,
        now_epoch=now_epoch,
        heartbeat_ttl_seconds=DEFAULT_HEARTBEAT_TTL_SECONDS,
        previous_nonces=previous_nonces,
    )


def default_demo_lifecycle_requests() -> tuple[LifecycleActionRequest, ...]:
    """Return deterministic lifecycle guard requests paired with `default_demo_inventory`."""
    return (
        LifecycleActionRequest(
            action="reload",
            model_id="gliner-cti",
            version="1.2.0",
            actor_id="alice",
            actor_role="analyst",
            active_job_ids=("job-101",),
            provenance="hf:knowledgator/gliner-cti@1.2.0",
        ),
        LifecycleActionRequest(
            action="evict",
            model_id="gliner-cti",
            version="1.2.0",
            actor_id="ops-admin",
            actor_role="admin",
            active_job_ids=("job-101",),
            provenance="hf:knowledgator/gliner-cti@1.2.0",
        ),
        LifecycleActionRequest(
            action="evict",
            model_id="legacy-ner",
            version="0.9.0",
            actor_id="ops-admin",
            actor_role="admin",
            active_job_ids=("job-101",),
            provenance="local:archive/legacy-ner-0.9.0",
        ),
        LifecycleActionRequest(
            action="pull",
            model_id="deberta-cti",
            version="2.0.0",
            actor_id="ops-admin",
            actor_role="admin",
            active_job_ids=(),
            provenance="",
            estimated_bytes=500_000_000,
        ),
        LifecycleActionRequest(
            action="pull",
            model_id="deberta-cti",
            version="2.0.0",
            actor_id="ops-admin",
            actor_role="admin",
            active_job_ids=(),
            provenance="hf:example/deberta-cti@2.0.0",
            estimated_bytes=500_000_000,
        ),
        LifecycleActionRequest(
            action="reload",
            model_id="bge-small",
            version="1.5.0",
            actor_id="ops-admin",
            actor_role="admin",
            active_job_ids=("job-101",),
            provenance="hf:BAAI/bge-small-en-v1.5@1.5.0",
        ),
    )
