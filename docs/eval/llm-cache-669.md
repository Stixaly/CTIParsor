# Bounded, Isolated, and Invalidatable LLM Response Cache (#669)

`pipeline/llm_cache.py` provides a standalone, thread-safe response cache for
CTIParsor's LLM call paths. It is designed to prevent redundant live calls while
preserving scope isolation, explicit invalidation, bounded disk/memory usage,
and clear separation from single-job resume checkpoints.

See [pipeline.md](../pipeline.md) for the stage overview and
[support-policy.md](../support-policy.md) for the repository's support
boundaries.

## Inventoried LLM call paths

`INVENTORIED_CALL_PATHS` lists the five LLM call paths covered by the cache key
contract:

- `stage3_chunk`: primary chunk extraction
- `stage3d_verify`: verification pass
- `stage3f_select`: candidate selection pass
- `stage3_doc_relations`: document-level relation extraction
- `stage1f_figure`: figure analysis

## Canonical cache key derivation

`compute_cache_key(spec)` computes a deterministic SHA-256 hex digest over
canonical sorted JSON containing `CACHE_SCHEMA_VERSION`
(`ctiparsor-llm-cache/1`) and all 11 fields of `CacheKeySpec`:

1. `call_path`
2. `content`
3. `effective_params`
4. `prompt_fingerprint`
5. `tools_fingerprint`
6. `provider`
7. `endpoint`
8. `model`
9. `model_revision`
10. `scope_id`
11. `tlp`

Changing any single field produces a different key. On read, `BoundedLLMCache.get`
also re-checks that the stored `scope_id` matches `spec.scope_id` as
defense-in-depth against cross-scope leakage.

## TTL, quotas, and LRU eviction

`CacheConfig` enforces bounded storage and positive finite lifetimes:

- `ttl_seconds` (default `86400.0`): entries with `expires_at <= now` are treated
  as misses and removed.
- `max_entries` (default `1024`): upper bound on stored response rows.
- `max_bytes` (default `32 MiB`): upper bound on cumulative serialized payload
  bytes.

Single payloads larger than `max_bytes` are refused without evicting valid
entries. After inserting a cacheable entry, expired entries are pruned first and
then least-recently-used entries (lowest `last_accessed_at`, tie-broken by
`created_at` and `cache_key`) are evicted until both `max_entries` and
`max_bytes` hold.

## Purge and invalidation

`BoundedLLMCache.purge(scope_id=..., model=..., call_path=...)` deletes entries
matching all supplied filters, or clears every entry in `llm_response_cache`
when no filter is supplied. The purged count is returned and accumulated in
`CacheStats.purges`.

## Opt-out and evaluation bypass

- Per-call `opt_out=True` bypasses both reads and writes and increments
  `bypassed_opt_out`.
- `CacheConfig(eval_bypass=True)` combined with `is_eval_run=True` bypasses both
  reads and writes and increments `bypassed_eval` so evaluation runs do not
  measure stale cached outputs as live behavior.
- Setting `enabled=False` disables reads and writes (`get` returns `None`,
  `put` returns `False`).

## Refusal of truncated and error responses

`is_cacheable_response(payload, response_meta=None)` rejects responses with
explicit reason codes:

- `invalid_payload`: non-mapping, empty mapping, or non-JSON-serializable value
- `truncated_or_error_response`: `status != "ok"`, `truncated is True`,
  `finish_reason` in `("length", "error", "content_filter")`, or
  `error is not None` (checked in both `payload` and `response_meta`)

Rejected writes increment `rejected_non_cacheable` and leave existing cache
entries untouched.

## Semantic equality

`semantic_equal(payload_a, payload_b)` recursively strips volatile metadata keys
(`timestamp`, `created_at`, `generated_at`, `elapsed_ms` by default) before
comparing canonical JSON representations.

## Strict separation from resume checkpoints (#1404)

`ResumeCheckpointStore` isolates single-job resume checkpoints in a dedicated
namespace (SQLite table `resume_checkpoints`, keyed by `(job_id, chunk_index)`).
`BoundedLLMCache` uses the separate `llm_response_cache` table:

- `BoundedLLMCache.purge(...)` never touches `resume_checkpoints`.
- `BoundedLLMCache.get(...)` never reads `resume_checkpoints`.
- A new job cannot consume another job's resume checkpoint as a cached response.

## Separate counter semantics (#1410)

`CacheStats` tracks three mutually distinct execution counts so telemetry never
conflates them:

- `cache_hits`: responses served from `llm_response_cache`
- `checkpoint_restores`: restores from single-job resume checkpoints (always `0`
  in `BoundedLLMCache`)
- `live_calls`: invocations of `compute_fn` via `get_or_compute`

Additional counters report `cache_misses`, `entries_count`, `total_bytes`,
`evictions`, `purges`, `storage_errors`, `bypassed_eval`, `bypassed_opt_out`,
and `rejected_non_cacheable`.

## Degraded storage fallback

When the SQLite backend encounters `sqlite3.Error` or `OSError` (for example an
unwritable path or corrupt database file), `BoundedLLMCache` records the error
in `storage_errors` and degrades gracefully (`get` returns `None`, `put` returns
`False`, `purge` returns `0`) instead of crashing the caller.

## CLI usage

`scripts/inspect_llm_cache.py` provides offline inspection and purge commands:

```bash
python scripts/inspect_llm_cache.py --db /path/to/cache.sqlite stats --json
python scripts/inspect_llm_cache.py --db /path/to/cache.sqlite purge --scope s1 --json
python scripts/inspect_llm_cache.py demo --json
```

## Scope limits

- `pipeline/llm_cache.py` is standalone and is **not** wired into
  `pipeline/stage3_llm.py` or `pipeline/orchestrator.py`.
- No database migration is added; the optional persistent backend uses a
  self-contained SQLite file.
