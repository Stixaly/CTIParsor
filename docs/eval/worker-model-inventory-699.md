# Multi-Worker Model Inventory and Lifecycle Guard (#699)

This evaluation note documents the standalone, pure-stdlib read-only
multi-worker model inventory and admin-gated lifecycle guard implemented in
`pipeline/worker_model_inventory.py` and exposed for local inspection via
`scripts/inspect_worker_models.py`.

## Scope and Unchanged Surfaces

This change intentionally leaves runtime request handling and worker execution
untouched:

- `api/worker.py`, `api/routes/`, `frontend/`, and `contract/` are **unchanged**.
- No new HTTP endpoints, database migrations, or external dependencies are added.
- Operational background for worker heartbeats and queue liveness lives in
  [operations.md](../operations.md); service guarantees live in
  [support-policy.md](../support-policy.md).

## Why an API-Level Module Flag Cannot Represent Worker-Loaded Models

In a multi-worker deployment, the API process and each worker process run in
separate address spaces (and separate containers in production). An in-memory
boolean or module registry inside the API process cannot tell whether a given
model is loaded in workers because:

1. **Worker autonomy:** each worker loads models lazily or at startup on its
   own schedule; an API-side flag only reflects API configuration.
2. **Stale heartbeats:** a hung or partitioned worker stops reporting, so any
   previously reported loaded-model list becomes unreliable once its age exceeds
   the heartbeat TTL (`DEFAULT_HEARTBEAT_TTL_SECONDS = 60.0`).
3. **Process restarts:** a worker container can restart with the same
   `worker_id` but a new `instance_nonce`. Until a steady-state fresh heartbeat
   arrives from the new process, earlier loaded-model claims are invalid.
4. **Shared cache vs. process memory:** multiple workers share a single cache
   root on disk (`DiskQuotaStatus`). A model being cached on disk does not imply
   it is loaded in memory, and evicting a cached artifact affects every worker
   referencing it.

## Read-Only Inventory vs. Admin Lifecycle Guard

`pipeline/worker_model_inventory.py` strictly separates observation from
mutation policy:

| Surface | Entry point | Purpose | Guarantees |
| --- | --- | --- | --- |
| Read-only inventory | `build_worker_inventory` | Combines `WorkerHeartbeat`, `ModelCacheEntry`, and `DiskQuotaStatus` into a `WorkerInventorySnapshot` (`ctiparsor-worker-models/1`). | Never mutates workers or cache; strips sensitive metadata keys; clears `loaded_models` unless `health_state == "fresh"`. |
| Lifecycle guard | `evaluate_lifecycle_action` | Evaluates `reload`, `pull`, and `evict` `LifecycleActionRequest` inputs and returns a `LifecycleActionDecision`. | Requires `actor_role in {"admin"}`; always sets `lock_required=True` and `applies_to="new_runs_only"`. |

## Core Semantics

- **Fresh worker (`health_state="fresh"`):** heartbeat age is within
  `heartbeat_ttl_seconds` and `instance_nonce` matches `previous_nonces` (when
  provided). Only fresh workers retain `loaded_models`.
- **Stale worker (`health_state="stale"`):** heartbeat age exceeds
  `heartbeat_ttl_seconds`. `loaded_models` is always cleared to `()`, never
  inferred from stale reports or API flags, and a warning is emitted.
- **Restarted worker (`health_state="restarted"`):** `instance_nonce` differs
  from `previous_nonces[worker_id]` while the heartbeat age is within TTL.
  `restarted_detected` is set to `True` and `loaded_models` is cleared to `()`
  until a subsequent steady-state fresh heartbeat confirms loaded models. If a
  restarted worker is also stale, `health_state` is `"stale"` with
  `restarted_detected=True`.
- **Clock skew:** if `reported_at > now_epoch`, `heartbeat_age_seconds` is
  clamped to `0.0` and a clock-skew warning is recorded.
- **Shared cache accounting:** `build_worker_inventory` sorts cache entries
  deterministically, matches configured and loaded specs against cache keys
  (`model_id@version`), warns when total cached bytes exceed `quota_bytes`, and
  warns when an entry remains pinned by a stale or unknown worker without
  silently unpinning it.
- **Disk-full and quota checks:** `DiskQuotaStatus.disk_full` is `True` when
  `free_bytes <= 0` or `used_bytes >= quota_bytes`. `pull` requests are refused
  when `disk_full` is `True`, when `used_bytes + estimated_bytes > quota_bytes`,
  or when `estimated_bytes > free_bytes`.
- **Unknown model versions:** `ModelCacheEntry` rejects blank or unknown
  versions (`""`, `"unknown"`, `"n/a"`, `"none"`, `"?"`, `"null"`, `"tbd"`)
  with `ValueError`. Worker heartbeats reporting unversioned or unknown model
  specs record them in `unknown_versions` and emit warnings.
- **Zero-secret exposure:** `sanitize_metadata` recursively strips keys
  matching `SENSITIVE_KEY_MARKERS` (`token`, `secret`, `password`, `api_key`,
  `credential`, `authorization`), case-insensitively with hyphens normalized to
  underscores. `ModelCacheEntry` rejects embedded credential patterns in
  `cache_path` and `provenance`; `evaluate_lifecycle_action` refuses `pull`
  requests with missing or credential-bearing provenance;
  `LifecycleActionRequest.to_dict()` redacts credential-bearing provenance.
- **Lifecycle guard enforcement:**
  - `action` outside `{"reload", "pull", "evict"}`, blank identifiers, or
    unknown versions raise `ValueError`.
  - Non-admin roles return `allowed=False` with `lock_required=True` and
    `applies_to="new_runs_only"`.
  - `evict` is refused when the target is absent or `in_use_by_workers` is
    non-empty.
  - `pull` is refused when provenance is missing/contains credentials, the disk
    is full, projected usage exceeds `quota_bytes`, or `estimated_bytes` exceeds
    `free_bytes`.
  - `reload` is refused when the target is absent from the shared cache.
  - All allowed and denied decisions carry `applies_to="new_runs_only"` so
    in-flight jobs keep their pinned models.

## Observed `--demo` CLI Output

Command:

```bash
~/.cache/ctiparsor-ci312/bin/python scripts/inspect_worker_models.py --demo
```

Observed output:

### Worker Model Inventory (`ctiparsor-worker-models/1`)

| Worker | Health | Age (s) | Restarted | Configured | Cached | Loaded | Unknown Versions |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `worker-a` | `fresh` | 12.0 | no | gliner-cti@1.2.0, bge-small@1.5.0 | bge-small@1.5.0, gliner-cti@1.2.0 | gliner-cti@1.2.0, bge-small@1.5.0 | - |
| `worker-b` | `stale` | 145.0 | no | gliner-cti@1.2.0 | gliner-cti@1.2.0 | - | - |
| `worker-c` | `restarted` | 8.0 | yes | gliner-cti@1.2.0, custom-ner@unknown | gliner-cti@1.2.0 | - | custom-ner@unknown |

### Shared Model Cache

| Model | Version | Size (bytes) | In Use By | Provenance |
| --- | --- | ---: | --- | --- |
| `bge-small` | `1.5.0` | 133000000 | worker-a | `hf:BAAI/bge-small-en-v1.5@1.5.0` |
| `gliner-cti` | `1.2.0` | 2400000000 | worker-a, worker-b | `hf:knowledgator/gliner-cti@1.2.0` |
| `legacy-ner` | `0.9.0` | 620000000 | - | `local:archive/legacy-ner-0.9.0` |

### Disk Quota Status

| Cache Root | Free (bytes) | Used (bytes) | Quota (bytes) | Total (bytes) | Disk Full |
| --- | ---: | ---: | ---: | ---: | --- |
| `/var/lib/ctiparsor/models` | 0 | 3153000000 | 3000000000 | 20000000000 | yes |

### Lifecycle Guard Decisions (Demo)

| Action | Model | Role | Allowed | Applies To | Lock Required | Reason |
| --- | --- | --- | --- | --- | --- | --- |
| `reload` | `gliner-cti@1.2.0` | `analyst` | no | `new_runs_only` | yes | role 'analyst' is not authorized for 'reload'; admin role required |
| `evict` | `gliner-cti@1.2.0` | `admin` | no | `new_runs_only` | yes | evict refused: gliner-cti@1.2.0 is still in use by workers: worker-a, worker-b |
| `evict` | `legacy-ner@0.9.0` | `admin` | yes | `new_runs_only` | yes | evict allowed for unused model legacy-ner@0.9.0 under cache lock |
| `pull` | `deberta-cti@2.0.0` | `admin` | no | `new_runs_only` | yes | pull refused: provenance is required for deberta-cti@2.0.0 |
| `pull` | `deberta-cti@2.0.0` | `admin` | no | `new_runs_only` | yes | pull refused: disk is full or quota reached under /var/lib/ctiparsor/models |
| `reload` | `bge-small@1.5.0` | `admin` | yes | `new_runs_only` | yes | reload allowed for cached model bge-small@1.5.0 under cache lock |

### Warnings

- disk full or quota reached under /var/lib/ctiparsor/models: free_bytes=0, used_bytes=3153000000, quota_bytes=3000000000
- shared cache entries total 3153000000 bytes, exceeding quota_bytes=3000000000
- worker-b: stale heartbeat (145.0s > ttl 60.0s): loaded_models cleared
- worker-c: worker restart detected (nonce changed from nonce-c-v1 to nonce-c-v2): loaded_models cleared until next steady-state fresh heartbeat
- worker-c: unknown or missing model version reported: custom-ner@unknown
- shared cache entry gliner-cti@1.2.0 remains pinned by stale worker worker-b
