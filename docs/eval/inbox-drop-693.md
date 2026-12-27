# Atomic Drop-Folder Inbox and Quarantine Contract (#693)

This document defines the stdlib-only drop-folder ingestion and quarantine
contract implemented in `pipeline/inbox_drop.py`. The service that creates reports
from it is `api/inbox.py` ([drop folder](../inbox.md)); `scripts/inbox_drop_worker.py`
runs it locally without the application. It complements operational guidance in
[operations.md](../operations.md) and the surface boundaries in
[support-policy.md](../support-policy.md).

## Why "stable size for 2 seconds" is unsafe

Polling a drop folder and treating a file as complete after its size stays
unchanged for a fixed window fails under realistic producer behavior:

- **Network pauses and slow writers** can stall for longer than 2 seconds,
  causing a worker to ingest a truncated PDF or Office archive.
- **Chunked copies and SFTP clients** flush in bursts; a pause between flushes
  looks identical to completion.
- **Multi-worker races** happen when two watchers observe the same stable file
  and both enqueue it.
- **Silent data loss** occurs if a worker deletes a source file before a
  durable enqueue record is committed.

This contract forbids time-based size stability heuristics and requires an
explicit completion signal from the producer.

## Directory layout

`InboxLayout` manages five directories beneath `--root`:

| Directory | Purpose |
|---|---|
| `incoming/` | Producer deposit target (non-recursive by default) |
| `processing/` | Worker-claimed files and atomic `<claim>.meta.json` journals |
| `done/` | Files moved after durable enqueue handoff succeeds |
| `rejected/` | Quarantined files and `<name>.reason.json` metadata sidecars |
| `state/` | `ledger.jsonl` (append-only SHA-256 -> `job_id`), `ledger.lock`, and `destinations.lock` (held while a file takes its name in `done/`, `rejected/` or `incoming/`) |

## Deposit protocols

### `atomic_rename` (default)

Producers write to a hidden dotfile (for example `.report.pdf.tmp`) or a file
with a partial suffix (`.part`, `.tmp`, `.uploading`, `.inprogress`) on the same
filesystem, then publish the completed file into `incoming/` with an atomic
rename (`os.replace` / `mv`).

The worker returns `skipped_partial` and leaves the entry untouched for:

- hidden dotfiles starting with `.`;
- partial suffixes (`.part`, `.tmp`, `.uploading`, `.inprogress`).

Reserved sidecars (`.ready`, `.reason.json`, `.meta.json`, `.tlp`) are ignored
as standalone ingestion candidates.

### `ready_marker`

For transports that cannot rename atomically, producers write `<filename>` into
`incoming/` and then create a regular, non-symlink `<filename>.ready` marker
alongside it. Files missing `<filename>.ready` yield `skipped_partial`
(`missing_ready_marker`) and stay untouched.

The `.ready` marker is removed **only after** the enqueue is recorded, or the file
is in `rejected/` — never before enqueue succeeds.

## Atomic multi-worker claiming

1. Before claiming or moving any ready entry, the worker checks free disk space
   against `min_free_bytes`. Insufficient space yields `deferred_disk_full`
   (`insufficient_disk_space`) without modifying `incoming/`.
2. The worker writes `<claim_path>.meta.json` atomically (temp file + fsync +
   `os.replace`) with `enqueued_job_id: null`, then claims the entry atomically using `os.replace(incoming, claim_path)`
   where `claim_path` lives in `processing/` as
   `<stem>.<worker_id>.<token>.claim<ext>`.
3. If `os.replace` raises `FileNotFoundError`, another worker won the race; the
   losing worker skips cleanly without error or double-enqueue.
4. Immediately after claiming, the worker hashes the claimed file in 64 KiB
   chunks and adds the digest to `<claim_path>.meta.json`.

## Deduplication and durable enqueue handoff

`state/ledger.lock` is locked with an exclusive inter-process `fcntl.flock`
around:

1. re-reading `state/ledger.jsonl` for an existing `sha256 -> job_id` mapping;
2. calling `enqueue_fn(claim_path, metadata)` when the digest is new;
3. appending the durable `sha256 -> job_id` record to `state/ledger.jsonl` with
   `flush()` and `os.fsync()`.

Duplicate content (same SHA-256 under any filename) is moved to `rejected/` with
`status="duplicate"`, `reason_code="duplicate_content"`, and `prior_job_id`
recorded in `<dest>.reason.json`. Only after `ledger.jsonl` is fsynced does the
worker clean up `.ready`/`.tlp` sidecars, move the claimed file to `done/`, and
remove `<claim_path>.meta.json`.

## Crash recovery

`InboxDropProcessor.recover_stale_claims(now_epoch=None)` scans `processing/`
for `.meta.json` journals older than `claim_stale_seconds`. A worker holds a lock on the
file it has claimed: while it runs, however slow, its claim is left alone.

- **Crash after enqueue** (`enqueued_job_id` present in `.meta.json` or in
  `state/ledger.jsonl`): moves the claimed file to `done/` without re-enqueuing,
  cleans up stale `.meta.json` and sidecars, and returns `status="recovered"`
  with `reason_code="completed_after_enqueue_crash"`.
- **Crash before enqueue** (`enqueued_job_id` absent in both `.meta.json` and
  `state/ledger.jsonl`): atomically returns the claimed file to `incoming/`
  (using a non-clobbering name if the original path already exists), removes the
  stale `.meta.json`, preserves sidecars, and returns `status="recovered"` with
  `reason_code="returned_to_incoming"`.
  A file deposited under the same name meanwhile is never overwritten, except on a
  filesystem without hard links (FAT), where a deposit made between the check and the
  rename still can be.
  Under another name, the file gets its own `.tlp` and `.ready`, so its marking follows it.
- **Journal without a claim** (a crash before the file was taken, or after it left):
  removes the journal, and the sidecars of an enqueued file.
- **Unreadable journal** (a `.meta.json` a crash cut short): quarantines the claim
  with `reason_code="unreadable_claim_metadata"`. Its original name and marking are
  lost, so it is not returned under the default marking.

A `ledger.jsonl` line that cannot be read is ignored with a warning: the file it
recorded counts as not seen yet. A claim that another worker has already moved is
skipped.

No source file is deleted prematurely in any branch.

## Hostile-file, path, and disk-full defenses

- **Symlinks**: checked with `os.lstat` / `stat.S_ISLNK` immediately; symlink
  targets are never opened, hashed, or deleted. The symlink entry itself is
  moved to `rejected/` with `reason_code="symlink_refused"` and a
  `.reason.json` sidecar. A symlinked `.ready` is refused the same way, a
  symlinked `.tlp` with `invalid_tlp_sidecar`.
- **Unsafe filenames**: names containing `/`, `\`, `..`, NUL, or ASCII control
  characters are rejected with `unsafe_filename` without opening them.
- **Subdirectories**: when `recursive=False` (default), subdirectories in
  `incoming/` are not traversed or deleted; they produce
  `reason_code="subdirectory_not_allowed"` and a `.reason.json` sidecar in
  `rejected/`.
- **Non-regular files**: FIFOs, sockets, and device nodes are refused without
  opening (`non_regular_file`).
- **Allowlist and bounds**: files with disallowed extensions
  (`disallowed_extension`), 0-byte size (`empty_file`), or size above
  `max_file_bytes` (`file_too_large`) are quarantined in `rejected/` with
  `.reason.json`.
- **Disk full**: both proactive `disk_usage_fn` checks and `OSError(errno.ENOSPC)`
  handlers return `deferred_disk_full` and preserve source/claimed files.

## Identity and TLP attribution

Every receipt and `enqueue_fn` metadata payload records:

- `actor_identity` (default `"inbox-drop"`);
- `tlp` (default `"TLP:AMBER"`), validated against `TLP:CLEAR`, `TLP:GREEN`,
  `TLP:AMBER`, `TLP:AMBER+STRICT`, and `TLP:RED`;
- `worker_id` and UTC `processed_at`.

An optional regular, non-symlink `<filename>.tlp` sidecar (at most 64 bytes)
overrides the default TLP for that file. Invalid sidecar contents, symlinks, or
oversized sidecars cause quarantine with `reason_code="invalid_tlp_sidecar"`
rather than silently downgrading TLP.

## CLI usage

```bash
python scripts/inbox_drop_worker.py \
  --root /path/to/inbox \
  --worker-id worker-1 \
  --mode atomic_rename \
  --tlp TLP:AMBER \
  --actor inbox-drop \
  --recover-stale \
  --json
```

Use `--dry-run` to inspect validation decisions without moving files or calling
the enqueue handler. The default CLI enqueue handler records deterministic
local IDs (`local-<sha256[:12]>`) in `<root>/state/enqueued.jsonl`.

| Exit code | Meaning |
|---|---|
| 0 | Every deposit was dealt with, rejected, duplicate and partial ones included |
| 1 | At least one deposit waits for disk space, or is on another filesystem than `processing/` |
| 2 | The configuration is refused, or `incoming/`, `processing/`, `done/` and `rejected/` are not on one filesystem |

## Scope limits

- Non-recursive by default (`recursive=False`).
- `scripts/inbox_drop_worker.py` is a local single-pass CLI: it does not connect to
  PostgreSQL or the HTTP API. `api/inbox.py` creates the reports.
- No change to the HTTP API, database schema, or STIX output contracts.
