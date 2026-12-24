"""Bounded, scope-isolated, and invalidatable LLM response cache (#669).

Provides a reusable library module with:
- Deterministic SHA-256 cache keys derived from canonical sorted JSON over all
  request, prompt, tool, provider, model, scope, and TLP dimensions.
- In-memory and persistent SQLite storage backends guarded by ``threading.RLock``.
- Bounded TTL, ``max_entries``, and ``max_bytes`` quotas with LRU eviction and
  refusal of oversized single entries.
- Targeted and full purge operations that never touch single-job resume
  checkpoints (strict separation from #1404 ``ResumeCheckpointStore``).
- Separate counters for ``cache_hits``, ``checkpoint_restores``, and
  ``live_calls`` (#1410), plus bypass and rejection tracking.
- Graceful fallback on storage errors (SQLite / filesystem failures).
- Refusal to cache empty, non-mapping, truncated, or error responses.
- Semantic equality comparison ignoring volatile timestamp/duration fields.

This module is intentionally standalone and is not wired into
``pipeline/stage3_llm.py`` or ``pipeline/orchestrator.py``.
"""
from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

CACHE_SCHEMA_VERSION = "ctiparsor-llm-cache/1"
INVENTORIED_CALL_PATHS = (
    "stage3_chunk",
    "stage3d_verify",
    "stage3f_select",
    "stage3_doc_relations",
    "stage1f_figure",
)
DEFAULT_TTL_SECONDS = 86400.0
DEFAULT_MAX_ENTRIES = 1024
DEFAULT_MAX_BYTES = 32 * 1024 * 1024

_NON_CACHEABLE_FINISH_REASONS = frozenset({"length", "error", "content_filter"})
_DEFAULT_IGNORE_KEYS = frozenset({"timestamp", "created_at", "generated_at", "elapsed_ms"})


def _canonical_json(value: Any) -> str:
    """Serialize ``value`` as deterministic canonical sorted JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _strip_ignored_keys(value: Any, ignore_keys: frozenset[str]) -> Any:
    """Recursively remove volatile keys from nested mappings and sequences."""
    if isinstance(value, Mapping):
        return {
            str(k): _strip_ignored_keys(v, ignore_keys)
            for k, v in value.items()
            if str(k) not in ignore_keys
        }
    if isinstance(value, list):
        return [_strip_ignored_keys(item, ignore_keys) for item in value]
    if isinstance(value, tuple):
        return [_strip_ignored_keys(item, ignore_keys) for item in value]
    return value


def _semantic_hash(payload: Mapping[str, Any], ignore_keys: frozenset[str] = _DEFAULT_IGNORE_KEYS) -> str:
    """Compute a SHA-256 digest of ``payload`` after stripping volatile keys."""
    stripped = _strip_ignored_keys(payload, ignore_keys)
    return sha256(_canonical_json(stripped).encode("utf-8")).hexdigest()


def _copy_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep JSON-safe dict copy of ``mapping``."""
    result: dict[str, Any] = json.loads(_canonical_json(dict(mapping)))
    return result


@dataclass(frozen=True)
class CacheKeySpec:
    """All 11 canonical dimensions that uniquely identify a cached LLM response."""

    call_path: str
    content: Any
    effective_params: Mapping[str, Any]
    prompt_fingerprint: str
    tools_fingerprint: str
    provider: str
    endpoint: str
    model: str
    model_revision: str
    scope_id: str
    tlp: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of all 11 cache key fields."""
        return {
            "call_path": self.call_path,
            "content": self.content,
            "effective_params": dict(self.effective_params),
            "prompt_fingerprint": self.prompt_fingerprint,
            "tools_fingerprint": self.tools_fingerprint,
            "provider": self.provider,
            "endpoint": self.endpoint,
            "model": self.model,
            "model_revision": self.model_revision,
            "scope_id": self.scope_id,
            "tlp": self.tlp,
        }


@dataclass(frozen=True)
class CacheConfig:
    """Configuration and quota bounds for ``BoundedLLMCache``."""

    enabled: bool = True
    ttl_seconds: float = DEFAULT_TTL_SECONDS
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_bytes: int = DEFAULT_MAX_BYTES
    eval_bypass: bool = False
    db_path: Path | str | None = None

    def __post_init__(self) -> None:
        """Validate quota bounds and TTL configuration."""
        if isinstance(self.ttl_seconds, bool) or not math.isfinite(self.ttl_seconds) or self.ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a finite positive number")
        if isinstance(self.max_entries, bool) or self.max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        if isinstance(self.max_bytes, bool) or self.max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this config."""
        return {
            "enabled": self.enabled,
            "ttl_seconds": self.ttl_seconds,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
            "eval_bypass": self.eval_bypass,
            "db_path": str(self.db_path) if self.db_path is not None else None,
        }


@dataclass(frozen=True)
class CacheEntry:
    """Stored metadata and serialized payload for one cached LLM response."""

    cache_key: str
    scope_id: str
    model: str
    call_path: str
    payload_json: str
    payload_bytes: int
    created_at: float
    expires_at: float
    last_accessed_at: float
    semantic_hash: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this entry."""
        return {
            "cache_key": self.cache_key,
            "scope_id": self.scope_id,
            "model": self.model,
            "call_path": self.call_path,
            "payload_json": self.payload_json,
            "payload_bytes": self.payload_bytes,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "last_accessed_at": self.last_accessed_at,
            "semantic_hash": self.semantic_hash,
        }


@dataclass(frozen=True)
class CacheStats:
    """Cache telemetry keeping hits, checkpoint restores, and live calls distinct (#1410)."""

    cache_hits: int
    cache_misses: int
    checkpoint_restores: int
    live_calls: int
    entries_count: int
    total_bytes: int
    evictions: int
    purges: int
    storage_errors: int
    bypassed_eval: int
    bypassed_opt_out: int
    rejected_non_cacheable: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of these statistics."""
        return {
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "checkpoint_restores": self.checkpoint_restores,
            "live_calls": self.live_calls,
            "entries_count": self.entries_count,
            "total_bytes": self.total_bytes,
            "evictions": self.evictions,
            "purges": self.purges,
            "storage_errors": self.storage_errors,
            "bypassed_eval": self.bypassed_eval,
            "bypassed_opt_out": self.bypassed_opt_out,
            "rejected_non_cacheable": self.rejected_non_cacheable,
        }


def compute_cache_key(spec: CacheKeySpec) -> str:
    """Compute a deterministic SHA-256 cache key over all 11 ``CacheKeySpec`` fields.

    Changing any single field (or ``CACHE_SCHEMA_VERSION``) produces a different
    hex digest.
    """
    envelope = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "spec": spec.to_dict(),
    }
    return sha256(_canonical_json(envelope).encode("utf-8")).hexdigest()


def is_cacheable_response(
    payload: Any,
    response_meta: Mapping[str, Any] | None = None,
) -> tuple[bool, str]:
    """Validate whether an LLM response may be stored in the cache.

    Returns ``(True, "ok")`` for non-empty JSON-serializable mappings without
    error or truncation markers. Otherwise returns ``(False, reason_code)``.
    """
    if not isinstance(payload, Mapping) or len(payload) == 0:
        return False, "invalid_payload"

    try:
        _canonical_json(dict(payload))
    except (TypeError, ValueError):
        return False, "invalid_payload"

    sources: list[Mapping[str, Any]] = [payload]
    if response_meta is not None:
        sources.append(response_meta)

    for source in sources:
        if "status" in source and source["status"] != "ok":
            return False, "truncated_or_error_response"
        if source.get("truncated") is True:
            return False, "truncated_or_error_response"
        if source.get("finish_reason") in _NON_CACHEABLE_FINISH_REASONS:
            return False, "truncated_or_error_response"
        if source.get("error") is not None:
            return False, "truncated_or_error_response"

    return True, "ok"


def semantic_equal(
    payload_a: Mapping[str, Any],
    payload_b: Mapping[str, Any],
    *,
    ignore_keys: frozenset[str] = _DEFAULT_IGNORE_KEYS,
) -> bool:
    """Compare two mappings for semantic equality while ignoring volatile keys."""
    stripped_a = _strip_ignored_keys(payload_a, ignore_keys)
    stripped_b = _strip_ignored_keys(payload_b, ignore_keys)
    return _canonical_json(stripped_a) == _canonical_json(stripped_b)


class ResumeCheckpointStore:
    """Isolated store for single-job resume checkpoints (#1404).

    Uses a separate SQLite table (``resume_checkpoints``) keyed by
    ``(job_id, chunk_index)`` or a separate in-memory dictionary. Never read by
    ``BoundedLLMCache.get`` and never deleted by ``BoundedLLMCache.purge``.
    """

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        """Initialize an in-memory or SQLite-backed resume checkpoint store."""
        self._db_path = Path(db_path) if db_path is not None else None
        self._clock_fn = clock_fn
        self._lock = threading.RLock()
        self._memory: dict[tuple[str, int], str] = {}
        self._conn: sqlite3.Connection | None = None
        if self._db_path is not None:
            self._init_sqlite()

    def _init_sqlite(self) -> None:
        """Open the SQLite database and create the ``resume_checkpoints`` table."""
        assert self._db_path is not None  # noqa: S101 - guarded by caller
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, check_same_thread=False)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS resume_checkpoints (
                job_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (job_id, chunk_index)
            )
            """
        )
        conn.commit()
        self._conn = conn

    def save_checkpoint(self, job_id: str, chunk_index: int, payload: Mapping[str, Any]) -> None:
        """Persist a resume checkpoint payload for ``(job_id, chunk_index)``."""
        if not job_id or not isinstance(job_id, str):
            raise ValueError("job_id must be a non-empty string")
        if isinstance(chunk_index, bool) or chunk_index < 0:
            raise ValueError("chunk_index must be a non-negative integer")
        payload_json = _canonical_json(dict(payload))
        now = float(self._clock_fn())
        with self._lock:
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT INTO resume_checkpoints (job_id, chunk_index, payload_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(job_id, chunk_index) DO UPDATE SET
                        payload_json = excluded.payload_json,
                        updated_at = excluded.updated_at
                    """,
                    (job_id, chunk_index, payload_json, now),
                )
                self._conn.commit()
            else:
                self._memory[(job_id, chunk_index)] = payload_json

    def load_checkpoint(self, job_id: str, chunk_index: int) -> dict[str, Any] | None:
        """Load the resume checkpoint for ``(job_id, chunk_index)``, or ``None``."""
        with self._lock:
            if self._conn is not None:
                row = self._conn.execute(
                    "SELECT payload_json FROM resume_checkpoints WHERE job_id = ? AND chunk_index = ?",
                    (job_id, chunk_index),
                ).fetchone()
                if row is None:
                    return None
                raw = row[0]
            else:
                raw = self._memory.get((job_id, chunk_index))
                if raw is None:
                    return None
            loaded: dict[str, Any] = json.loads(raw)
            return loaded

    def delete_job(self, job_id: str) -> int:
        """Delete all checkpoints belonging to ``job_id`` and return the count removed."""
        with self._lock:
            if self._conn is not None:
                cursor = self._conn.execute(
                    "DELETE FROM resume_checkpoints WHERE job_id = ?",
                    (job_id,),
                )
                self._conn.commit()
                return int(cursor.rowcount)
            keys = [key for key in self._memory if key[0] == job_id]
            for key in keys:
                del self._memory[key]
            return len(keys)

    def count(self) -> int:
        """Return the total number of stored resume checkpoints."""
        with self._lock:
            if self._conn is not None:
                row = self._conn.execute("SELECT COUNT(*) FROM resume_checkpoints").fetchone()
                return int(row[0]) if row is not None else 0
            return len(self._memory)

    def close(self) -> None:
        """Close the underlying SQLite connection, if open."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


class BoundedLLMCache:
    """Thread-safe bounded LLM response cache with in-memory and SQLite backends.

    Stores responses in the ``llm_response_cache`` table (or an internal dict)
    and never reads or purges ``resume_checkpoints``.
    """

    def __init__(
        self,
        config: CacheConfig,
        *,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        """Initialize the cache with the given ``CacheConfig`` and optional clock."""
        self._config = config
        self._db_path = Path(config.db_path) if config.db_path is not None else None
        self._clock_fn = clock_fn
        self._lock = threading.RLock()
        self._memory: dict[str, CacheEntry] = {}
        self._conn: sqlite3.Connection | None = None
        self._sqlite_broken = False

        self._cache_hits = 0
        self._cache_misses = 0
        self._checkpoint_restores = 0
        self._live_calls = 0
        self._evictions = 0
        self._purges = 0
        self._storage_errors = 0
        self._bypassed_eval = 0
        self._bypassed_opt_out = 0
        self._rejected_non_cacheable = 0

        if self._db_path is not None:
            self._init_sqlite()

    def _init_sqlite(self) -> None:
        """Initialize the SQLite backend, recording storage errors without raising."""
        if self._db_path is None:
            return
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self._db_path), timeout=5.0, check_same_thread=False)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS llm_response_cache (
                    cache_key TEXT PRIMARY KEY,
                    scope_id TEXT NOT NULL,
                    model TEXT NOT NULL,
                    call_path TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    last_accessed_at REAL NOT NULL,
                    semantic_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_llm_cache_lru ON llm_response_cache (last_accessed_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_llm_cache_filter ON llm_response_cache (scope_id, model, call_path)"
            )
            conn.commit()
            self._conn = conn
            self._sqlite_broken = False
        except (sqlite3.Error, OSError):
            self._storage_errors += 1
            self._conn = None
            self._sqlite_broken = True

    def _handle_storage_error(self) -> None:
        """Record a storage failure and detach any broken SQLite connection."""
        self._storage_errors += 1
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                self._conn = None
            else:
                self._conn = None
        self._sqlite_broken = True

    def _prune_expired_locked(self, now: float) -> None:
        """Remove entries whose ``expires_at <= now`` while holding ``_lock``."""
        if self._conn is not None:
            self._conn.execute("DELETE FROM llm_response_cache WHERE expires_at <= ?", (now,))
            self._conn.commit()
        else:
            expired = [key for key, entry in self._memory.items() if entry.expires_at <= now]
            for key in expired:
                del self._memory[key]

    def _evict_lru_locked(self) -> None:
        """Evict least-recently-used entries until count and byte quotas hold."""
        if self._conn is not None:
            while True:
                row = self._conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM llm_response_cache"
                ).fetchone()
                count = int(row[0]) if row is not None else 0
                total_bytes = int(row[1]) if row is not None else 0
                if count <= self._config.max_entries and total_bytes <= self._config.max_bytes:
                    break
                victim = self._conn.execute(
                    """
                    SELECT cache_key FROM llm_response_cache
                    ORDER BY last_accessed_at ASC, created_at ASC, cache_key ASC
                    LIMIT 1
                    """
                ).fetchone()
                if victim is None:
                    break
                self._conn.execute("DELETE FROM llm_response_cache WHERE cache_key = ?", (victim[0],))
                self._evictions += 1
            self._conn.commit()
        else:
            while (
                len(self._memory) > self._config.max_entries
                or sum(entry.payload_bytes for entry in self._memory.values()) > self._config.max_bytes
            ):
                victim_key = min(
                    self._memory,
                    key=lambda k: (
                        self._memory[k].last_accessed_at,
                        self._memory[k].created_at,
                        self._memory[k].cache_key,
                    ),
                )
                del self._memory[victim_key]
                self._evictions += 1

    def get(
        self,
        spec: CacheKeySpec,
        *,
        opt_out: bool = False,
        is_eval_run: bool = False,
    ) -> dict[str, Any] | None:
        """Look up a cached response for ``spec``, enforcing bypass, scope, and TTL."""
        with self._lock:
            if not self._config.enabled:
                self._cache_misses += 1
                return None
            if opt_out:
                self._bypassed_opt_out += 1
                return None
            if is_eval_run and self._config.eval_bypass:
                self._bypassed_eval += 1
                return None
            if self._db_path is not None and (self._sqlite_broken or self._conn is None):
                self._storage_errors += 1
                self._cache_misses += 1
                return None

            cache_key = compute_cache_key(spec)
            now = float(self._clock_fn())

            try:
                if self._conn is not None:
                    row = self._conn.execute(
                        """
                        SELECT scope_id, payload_json, expires_at
                        FROM llm_response_cache
                        WHERE cache_key = ?
                        """,
                        (cache_key,),
                    ).fetchone()
                    if row is None:
                        self._cache_misses += 1
                        return None
                    stored_scope, payload_json, expires_at = row
                    if stored_scope != spec.scope_id:
                        self._cache_misses += 1
                        return None
                    if float(expires_at) <= now:
                        self._conn.execute("DELETE FROM llm_response_cache WHERE cache_key = ?", (cache_key,))
                        self._conn.commit()
                        self._cache_misses += 1
                        return None
                    self._conn.execute(
                        "UPDATE llm_response_cache SET last_accessed_at = ? WHERE cache_key = ?",
                        (now, cache_key),
                    )
                    self._conn.commit()
                else:
                    entry = self._memory.get(cache_key)
                    if entry is None:
                        self._cache_misses += 1
                        return None
                    if entry.scope_id != spec.scope_id:
                        self._cache_misses += 1
                        return None
                    if entry.expires_at <= now:
                        del self._memory[cache_key]
                        self._cache_misses += 1
                        return None
                    payload_json = entry.payload_json
                    self._memory[cache_key] = CacheEntry(
                        cache_key=entry.cache_key,
                        scope_id=entry.scope_id,
                        model=entry.model,
                        call_path=entry.call_path,
                        payload_json=entry.payload_json,
                        payload_bytes=entry.payload_bytes,
                        created_at=entry.created_at,
                        expires_at=entry.expires_at,
                        last_accessed_at=now,
                        semantic_hash=entry.semantic_hash,
                    )
            except (sqlite3.Error, OSError):
                self._handle_storage_error()
                self._cache_misses += 1
                return None

            try:
                loaded = json.loads(payload_json)
            except (TypeError, ValueError):
                self._storage_errors += 1
                self._cache_misses += 1
                return None
            if not isinstance(loaded, dict):
                self._storage_errors += 1
                self._cache_misses += 1
                return None

            self._cache_hits += 1
            return loaded

    def put(
        self,
        spec: CacheKeySpec,
        payload: Mapping[str, Any],
        *,
        response_meta: Mapping[str, Any] | None = None,
        opt_out: bool = False,
        is_eval_run: bool = False,
    ) -> bool:
        """Store ``payload`` under ``spec`` if cacheable, permitted, and within quotas."""
        with self._lock:
            if not self._config.enabled:
                return False
            if opt_out:
                self._bypassed_opt_out += 1
                return False
            if is_eval_run and self._config.eval_bypass:
                self._bypassed_eval += 1
                return False

            cacheable, _reason = is_cacheable_response(payload, response_meta)
            if not cacheable:
                self._rejected_non_cacheable += 1
                return False

            payload_json = _canonical_json(dict(payload))
            payload_bytes = len(payload_json.encode("utf-8"))
            if payload_bytes > self._config.max_bytes:
                self._rejected_non_cacheable += 1
                return False

            if self._db_path is not None and (self._sqlite_broken or self._conn is None):
                self._storage_errors += 1
                return False

            cache_key = compute_cache_key(spec)
            now = float(self._clock_fn())
            expires_at = now + self._config.ttl_seconds
            sem_hash = _semantic_hash(payload)

            try:
                self._prune_expired_locked(now)
                if self._conn is not None:
                    self._conn.execute(
                        """
                        INSERT INTO llm_response_cache (
                            cache_key, scope_id, model, call_path, payload_json,
                            payload_bytes, created_at, expires_at, last_accessed_at, semantic_hash
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(cache_key) DO UPDATE SET
                            scope_id = excluded.scope_id,
                            model = excluded.model,
                            call_path = excluded.call_path,
                            payload_json = excluded.payload_json,
                            payload_bytes = excluded.payload_bytes,
                            created_at = excluded.created_at,
                            expires_at = excluded.expires_at,
                            last_accessed_at = excluded.last_accessed_at,
                            semantic_hash = excluded.semantic_hash
                        """,
                        (
                            cache_key,
                            spec.scope_id,
                            spec.model,
                            spec.call_path,
                            payload_json,
                            payload_bytes,
                            now,
                            expires_at,
                            now,
                            sem_hash,
                        ),
                    )
                    self._conn.commit()
                else:
                    self._memory[cache_key] = CacheEntry(
                        cache_key=cache_key,
                        scope_id=spec.scope_id,
                        model=spec.model,
                        call_path=spec.call_path,
                        payload_json=payload_json,
                        payload_bytes=payload_bytes,
                        created_at=now,
                        expires_at=expires_at,
                        last_accessed_at=now,
                        semantic_hash=sem_hash,
                    )
                self._evict_lru_locked()
            except (sqlite3.Error, OSError):
                self._handle_storage_error()
                return False

            return True

    def get_or_compute(
        self,
        spec: CacheKeySpec,
        compute_fn: Callable[[], Mapping[str, Any] | tuple[Mapping[str, Any], Mapping[str, Any] | None]],
        *,
        opt_out: bool = False,
        is_eval_run: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Return ``(payload, cache_hit)``, invoking ``compute_fn`` only on cache miss.

        ``compute_fn`` may return either a payload mapping or a
        ``(payload, response_meta)`` 2-tuple. It executes outside the cache lock.
        """
        cached = self.get(spec, opt_out=opt_out, is_eval_run=is_eval_run)
        if cached is not None:
            return cached, True

        result = compute_fn()
        response_meta: Mapping[str, Any] | None = None
        payload: Mapping[str, Any]
        if isinstance(result, tuple) and len(result) == 2:
            payload, response_meta = result
        else:
            payload = result

        with self._lock:
            self._live_calls += 1

        self.put(
            spec,
            payload,
            response_meta=response_meta,
            opt_out=opt_out,
            is_eval_run=is_eval_run,
        )
        return _copy_mapping(payload) if isinstance(payload, Mapping) else dict(payload), False

    def purge(
        self,
        *,
        scope_id: str | None = None,
        model: str | None = None,
        call_path: str | None = None,
    ) -> int:
        """Delete matching entries from ``llm_response_cache`` and return the count.

        When all filters are ``None``, purges every entry in the response cache.
        Never touches ``resume_checkpoints``.
        """
        with self._lock:
            if self._db_path is not None and (self._sqlite_broken or self._conn is None):
                self._storage_errors += 1
                return 0

            try:
                if self._conn is not None:
                    clauses: list[str] = []
                    params: list[str] = []
                    if scope_id is not None:
                        clauses.append("scope_id = ?")
                        params.append(scope_id)
                    if model is not None:
                        clauses.append("model = ?")
                        params.append(model)
                    if call_path is not None:
                        clauses.append("call_path = ?")
                        params.append(call_path)
                    if clauses:
                        where_sql = " WHERE " + " AND ".join(clauses)
                        cursor = self._conn.execute(
                            f"DELETE FROM llm_response_cache{where_sql}",
                            params,
                        )
                    else:
                        cursor = self._conn.execute("DELETE FROM llm_response_cache")
                    self._conn.commit()
                    deleted = int(cursor.rowcount)
                else:
                    to_delete = [
                        key
                        for key, entry in self._memory.items()
                        if (scope_id is None or entry.scope_id == scope_id)
                        and (model is None or entry.model == model)
                        and (call_path is None or entry.call_path == call_path)
                    ]
                    for key in to_delete:
                        del self._memory[key]
                    deleted = len(to_delete)
            except (sqlite3.Error, OSError):
                self._handle_storage_error()
                return 0

            self._purges += deleted
            return deleted

    def stats(self) -> CacheStats:
        """Return a snapshot of cache counters and current occupancy."""
        with self._lock:
            entries_count = 0
            total_bytes = 0
            if self._conn is not None:
                try:
                    row = self._conn.execute(
                        "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM llm_response_cache"
                    ).fetchone()
                    if row is not None:
                        entries_count = int(row[0])
                        total_bytes = int(row[1])
                except (sqlite3.Error, OSError):
                    self._handle_storage_error()
            elif self._db_path is None:
                entries_count = len(self._memory)
                total_bytes = sum(entry.payload_bytes for entry in self._memory.values())

            return CacheStats(
                cache_hits=self._cache_hits,
                cache_misses=self._cache_misses,
                checkpoint_restores=self._checkpoint_restores,
                live_calls=self._live_calls,
                entries_count=entries_count,
                total_bytes=total_bytes,
                evictions=self._evictions,
                purges=self._purges,
                storage_errors=self._storage_errors,
                bypassed_eval=self._bypassed_eval,
                bypassed_opt_out=self._bypassed_opt_out,
                rejected_non_cacheable=self._rejected_non_cacheable,
            )

    def close(self) -> None:
        """Close the underlying SQLite connection, if open."""
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    self._conn = None
                else:
                    self._conn = None
