# Operations

What to watch on a running install, and what each signal does not say. The
commands are for the Compose stack ([docker.md](docker.md)) on its default
address, `127.0.0.1:8000`; use your `CTI_BIND` and `CTI_PORT`.

| Question | Look at |
|---|---|
| Does the API answer, and its database? | `GET /api/health` |
| Is a worker running, busy or idle? Is the queue backing up? | `GET /api/queue/status` |
| Why did a report fail? | its last progress event, and the worker's log |
| What fills the disk? | `docker system df -v`, `du` in `cti-state` |
| How many reports at once? | `WORKER_MAX_CONCURRENT`, `CTI_WORKER_MEMORY` |
| Should someone be paged? | `GET /metrics`, and the alert rules of *Monitoring and alerts* |

## Health

```bash
curl -fsS http://127.0.0.1:8000/api/health
```

- **200** `{"status": "ok"}`: the API answers, and the database answered a
  `SELECT 1`. The API serves only once its start has brought the database to
  the code's schema version (ADR-0077).
- **503** `{"status": "degraded", "detail": "job store unreachable"}`: PostgreSQL
  does not answer. The app's log says why (`[health] job store unreachable:`).
- The image's `HEALTHCHECK` calls it every 30 s: `docker compose ps` shows
  `app` as `healthy` or `unhealthy`. Check the status code, not the body.
- It does not say whether a worker runs (the queue status does), whether the
  models are in `cti-cache` (`docker compose run --rm worker check`), whether the
  LLM provider answers, or how much disk is left.

`docker compose ps worker` shows the worker `healthy` while its queue loop
touches its liveness file (`WORKER_ALIVE_FILE`) at least once every two
minutes. The loop touches it on every pass (`WORKER_POLL_S`, 2 s) as long as
the last write of its row in the database (every `WORKER_HEARTBEAT_S`, 30 s:
see below) succeeded. A worker that PostgreSQL does not answer turns
`unhealthy` a few minutes later: its next heartbeat fails, the file ages two
minutes, then three checks 30 s apart fail. Its log says why
(`Exception in stamp_worker: ...`, then `run_once: not touching the alive
file`). The first heartbeat that reaches the database again makes it
`healthy`. A loop that hangs stops touching the file too. It does not say that
a report would succeed: the models and the LLM are not checked. Docker
restarts a container that exits, not one that is `unhealthy`.

## The queue and its workers

```bash
curl -fsS http://127.0.0.1:8000/api/queue/status | python3 -m json.tool
```

With `AUTH_MODE` set to `local`, `oidc` or `both`, this route needs a signed-in
reader or a token: add `-H "Authorization: Bearer ctp_..."` to the `curl`. Only
`/api/health` is open. With the default `AUTH_MODE=off`, no token is needed.

```json
{ "role": "api", "backend": "postgresql",
  "counts": { "queued": 0, "processing": 0, "failed": 0 },
  "queue": { "depth": 0, "max_depth": 50,
             "oldest_queued_job_id": null, "oldest_queued_seconds": null,
             "by_priority": { "low": { "depth": 0, "oldest_seconds": null },
                              "normal": { "depth": 0, "oldest_seconds": null },
                              "high": { "depth": 0, "oldest_seconds": null } } },
  "workers": [ { "worker_id": "df6e6f3dc69f:7:e49bd3", "state": "idle", "role": "worker",
                 "max_concurrent": 1, "app_version": "0.2.0",
                 "started_at": "2026-10-31T23:52:06.970369+00:00", "running_jobs": 0,
                 "heartbeat_seconds_ago": 2.3, "oldest_heartbeat_seconds_ago": null,
                 "stale": false } ],
  "worker_summary": { "alive": 1, "busy": 0, "idle": 1, "stale": 0,
                      "capacity": 1, "idle_slots": 1 } }
```

- `role` is this API process's (`CTIPARSOR_ROLE`). In role `api`, the
  Compose default for `app`, the API runs no queue loop: the workers listed
  are the `worker` containers. In role `all` it runs its own, listed with
  `role: "all"`.
- `counts`: the reports by status, read from the database; `queued`,
  `processing` and `failed` are always there.
- `queue.depth` against `queue.max_depth` (`API_QUEUE_MAX_DEPTH`, 50; 0 = no
  limit). At the limit, an upload, a pasted text or a URL capture is answered
  503 ("The processing queue is full") and that report is marked failed.
  `oldest_queued_seconds`: how long the oldest report has waited.
- `workers`: one entry per queue loop that runs. Each loop writes its row in
  the database when it starts and every `WORKER_HEARTBEAT_S` (30 s), busy or
  idle, and deletes it when it stops cleanly (`docker compose stop`, a smaller
  `--scale`, the API stopping in role `all`). `state` is:
  - `busy`: a heartbeat within `WORKER_LEASE_TIMEOUT_S` (180 s), and
    `running_jobs` (counted from the reports in `processing`) above 0;
  - `idle`: a heartbeat within the lease, no report;
  - `stale`: no heartbeat for longer than the lease. The process died or
    hangs: its reports go back to the queue, and its row is deleted an hour
    after its last heartbeat by any loop that runs.

  `heartbeat_seconds_ago` is the age of the worker's latest heartbeat, that
  of its row or of one of its reports, and `stale` is `true` when it is above
  the lease. `oldest_heartbeat_seconds_ago` is the age of the oldest
  heartbeat of its reports, `null` when it runs none.
- `worker_summary`: `alive` (busy and idle), `capacity` (the sum of their
  `max_concurrent`; `null` when one is unlimited or unknown) and `idle_slots`.

**No live worker** (`worker_summary.alive` is 0): nothing starts the queued
reports. That is expected for a few seconds while a worker starts (it writes
its row on its first pass), while `app` and `worker` are stopped for a backup,
or when no worker is meant to run (`--scale worker=0`). Otherwise:
`docker compose ps worker` and `docker compose logs worker`.

What it does not say:

- Why a worker is `stale`: the logs do.
- That a worker which crashed is gone, until its lease expires: for up to
  180 s it is listed as it was, and counted in `capacity`.
- Anything about a worker that cannot reach the database: it writes no row,
  so it is not listed, or turns `stale` if it was. Its container turns
  `unhealthy` (*Health*, above).
- An idle worker of a version before schema version 14 (during an upgrade)
  writes no row: it is listed only while it holds a report, with `role`,
  `max_concurrent` and `started_at` at `null`, and `capacity` is then `null`.
- Whether the next report will succeed.

## Failed reports

`counts.failed` counts them. The dashboard says "Pipeline failed", the progress
dialog "Pipeline failed — check server logs": the page does not give the
reason. Two places do:

- The report's last progress event. The stream of a finished report ends
  there:

  ```bash
  curl -sN http://127.0.0.1:8000/api/jobs/<job-id>/progress
  ```

  ends with `event: done` and `data: {"status": "failed", "error": "..."}`.
- The worker's log, `docker compose logs worker | grep <job-id>`:
  `[Worker ERROR] job <id>: ...`, `[Worker TIMEOUT] job <id>: ...` (past
  `WORKER_JOB_TIMEOUT`, 1800 s), or `Subprocess for job <id> crashed: ...`
  (the subprocess was killed, often by the OOM killer: see *Sizing*).

A report refused because the queue was full fails with "Queue is full (N jobs
waiting) — try again later"; one whose uploaded file is gone, with "uploaded
file is missing".

## After a worker is killed

1. Check `docker compose ps worker` and `docker compose logs worker`. If only
   the ingestion subprocess died, its surviving parent marks the job `failed`
   and records the reason in the `done` event above. Check memory limits
   before retrying. There is no lease to wait out for a settled failure.
2. If the container died, run `docker compose up -d worker` if it has not
   restarted. Keep the existing volumes. Do not upload the report again.
   The loop checks for lost leases on each pass. By default heartbeats are
   30 s apart (`WORKER_HEARTBEAT_S`); allow 180 s from the last heartbeat
   (`WORKER_LEASE_TIMEOUT_S`) plus a poll. A `processing` job returns to
   `queued`, a `running` rebuild to `pending`. An expired lease with
   `attempts` at or above the limit means quarantine (`failed`). Both
   `JOB_MAX_ATTEMPTS` and `REBUILD_MAX_ATTEMPTS` default to 3. A new finalize
   reuses the rebuild row, including its previous claim count, so even the
   first lost lease of a later revision can reach the limit. Check the reason
   (`done` for ingestion, `rebuild_jobs.result` for rebuilds).
3. Follow ingestion at `GET /api/jobs/<id>/progress`. Stage 3 can reuse
   completed chunks from `output/<id>_stage3.ckpt.json` if the fingerprint
   matches. A rebuild runs in a worker thread and recomputes stages 4 and 5
   from the stored review decisions. Check `[rebuild]` in the worker log,
   then `GET /api/jobs/<id>/bundle/status`: expect `bundle_stale: false`
   and equal `review_revision` and `bundle_review_revision`. Verify the
   decision in `GET /api/jobs/<id>/bundle`. After a failed rebuild, resolve
   the logged cause and request `POST /api/jobs/<id>/finalize` again.

PostgreSQL is authoritative: the API serves the committed bundle, and the
file in `output/` is a copy of it. The file is written just before the
bundle is committed, so a commit that fails, a run cancelled at its end, or a
kill between the two can leave a file that is newer than the committed bundle.
It is repaired without any action (#1508): a mark,
`output/.ctiparsor-publish-<16 hex>.mark`, is written before the file is
replaced (for an analysis, when it starts). It is settled at the end of the
analysis, or at once when a commit failed, else at the next start of the API or
of a worker, or at the worker's next sweep (`JOB_RETENTION_SWEEP_S`, one hour by
default). The file is rewritten from the committed bundle, or removed when there
is none or when the report was deleted. To check, or to force it:

1. `docker compose exec worker sh -c 'ls -A /app/state/output | grep ^.ctiparsor-publish-'`
   prints nothing when no analysis or publication is in progress.
2. `docker compose restart worker` settles the marks. The log says
   `[cleanup] interrupted publication settled (…): export restored`
   (or `removed`, or `unchanged`). A mark that stays has an error line with
   its cause; one whose report is being analysed waits for the end of the run.
3. The file `output/<report>_<id>_bundle.json` (`…_bundle_invalid.json` when
   Stage 5 refused the bundle) then equals the committed `jobs.bundle_json`. If the rebuild itself was lost, request
   `POST /api/jobs/<id>/finalize` again.
Atomic replacement protects readers against a process kill, not a power
loss or machine crash: the file is synced, but its parent directory is not.
For regular files the replacement preserves the existing read, write and
execute bits; a new file is created 0600, readable by its owner only (before
#1050 it followed the process umask, usually 0644): read the exports as the
user the worker runs as, or change their mode. Replacement creates a
new inode and does not copy ownership, special mode bits or custom ACLs.

## Disk

| Volume | What grows | How to see it |
|---|---|---|
| `pg-data-18` | every report: its text, entities, relationships, decisions, progress events, bundle, ledger and baseline (up to 20 MB); the detection-rule store | `docker system df -v` |
| `cti-state` | `uploads/` (each source, up to 50 MB), `output/` (exported bundles, Stage 3 checkpoints) | `docker compose exec app du -sh /app/state/uploads /app/state/output` |
| `cti-cache` | the models (2.6 GB) and corpora (0.2 GB) `bootstrap` downloads; it grows when they are downloaded again | `docker system df -v` |

- Nothing is deleted by default. Deleting a report deletes its rows and files;
  `JOB_RETENTION_DAYS` (0 = never) deletes the finished reports idle for more
  than N days ([configuration.md](configuration.md),
  [what counts as activity](#what-counts-as-activity)).
- A deleted report's rows go first. A file the filesystem refuses to remove (a
  permission, a locked file, a volume that is not mounted) stays on disk, and
  its path is kept in the table `job_file_cleanups` (version 22) until it is
  removed. The removal is retried at each start of the API and of a worker, on
  each retention sweep (hourly by default), and by a `DELETE` of the same report
  id. The `DELETE` answer then carries `files_pending`, the number of files
  still waiting. To see them:
  `SELECT job_id, path, attempts, last_error FROM job_file_cleanups;`. A row
  whose `attempts` keeps rising is a file the API process cannot remove: check
  its owner and mode on the state volume. A row is dropped without removing its
  file when its path is not directly in `uploads/`, `uploads/meta/` or `output/`.
- Ingestion and finalize write `output/.ctiparsor-export-<16 hex>.tmp`
  before renaming it into place. A kill can leave an incomplete temp file.
  Leave recent files alone: the API and worker sweep matching files older
  than one hour at startup, and the worker repeats the sweep on its
  retention timer even when job retention is disabled.
  An export whose final name was a symbolic link is replaced by a regular
  file: the link is not followed, so its target is not written.
- The container logs are capped: 5 files of 50 MB for each `app` and `worker`
  container, 3 of 20 MB for `postgres`.
- After a few rebuilds the BuildKit cache is the largest item;
  `docker builder prune` reclaims it ([docker.md](docker.md)).
- No route reports the free space. Watch the filesystem of Docker's data
  directory (`docker info --format '{{.DockerRootDir}}'`, then `df -h` on it).

### What counts as activity

The retention sweep (`JOB_RETENTION_DAYS`) deletes a finished report only when
both of its clocks are older than the window:

- `updated_at`, the last change the worker or a request made to the report
  (a run ending, a bundle built, a status change);
- `activity_at`, the last human decision or edit on its entities or
  relationships (migration 21).

Activity is written in the same transaction as the change it records, so a
change that fails or is rolled back does not renew the report. These renew
`activity_at`:

- accepting, rejecting or resetting an entity or a relationship (`PATCH`, and
  the bulk routes `POST .../entities/bulk`, `POST .../entities/accept-pending`,
  `POST .../relationships/bulk`), when the change touched at least one row;
- creating, editing or deleting an entity or a relationship (`POST`, `PATCH`,
  `DELETE`).

These do not: reading a report (`GET`, polling the status). Finalizing a report
does renew it, but through `updated_at`: publishing the rebuilt bundle sets it.
The automatic accept at the end of a run is part of that run, which also sets
`updated_at`.

Existing reports: migration 21 sets `activity_at` from the newest analyst
decision in the decision journal. Edits that were not decisions (a value or a
type changed by hand) are not in the journal and are not counted for reports
that were last touched before the upgrade.

A report kept by the sweep keeps its rows, decisions and files. The sweep logs
`[retention] swept <n> job(s) older than <d>d` ([Logs](#logs)).

## Sizing

- `WORKER_MAX_CONCURRENT` (default 1, in the code as in Compose): the reports
  one worker runs at once. Each holds about 4.4 GB, mostly GLiNER. A run
  loads the GLiNER model when `GLINER_ENTITY_TYPES` names a type, which the
  default does (ADR-0098).
- `CTI_WORKER_MEMORY` (default `6g`): the worker's memory limit. Size it
  `WORKER_MAX_CONCURRENT × 4.4 GB + 1 GB`. Past it, the OOM killer takes a
  report's subprocess and that report fails; the worker goes on.
- More reports at once: raise both, or add workers with
  `docker compose up -d --scale worker=2` (each with its own limit and
  memory); `worker_summary.capacity` sums their slots.
- Measure it on your host: `docker compose run --rm dev python
  scripts/measure_cold_start.py` ([deployment.md](deployment.md#5-workers-and-memory)).
- `API_QUEUE_MAX_DEPTH` bounds the wait: past it, uploads get a 503.
- An urgent report: set its priority to High on its card of the dashboard, or with
  `PUT /api/jobs/{id}/priority` (role `analyst`). See [Priority of a waiting
  report](#priority-of-a-waiting-report).

### Priority of a waiting report

A report is `low`, `normal` (the default) or `high`. One level is a head start of
`QUEUE_PRIORITY_HEAD_START_MIN` minutes (240): the queue takes a high report as if it
had been sent four hours earlier, and a low one as if it had been sent four hours
later. Reports of one level leave in the order they arrived.

- A normal report is only ever overtaken by the high ones sent in the four hours after
  it, a low one by the high ones of the eight hours after it. A constant flow of urgent
  reports does not hold it back for longer.
- The other side of that rule: a high report does not overtake a normal one that was
  sent more than four hours before it.
- A report that has started is never stopped for another one, and its priority no longer
  changes (409).
- A report given back by a worker that died keeps its priority and its place.
- Every change is in the audit log, with the priority before and after.
- A new value of the setting applies to the next changes of priority, not to the reports
  already moved. A rerun starts at `normal`.
- `GET /api/queue/status` (`queue.by_priority`) and `/metrics` give the number of waiting
  reports of each priority and how long the oldest has waited.

## Backups

With the `backup` profile on, the status of the last run is in the file
`/backup-status/status.json` on the `cti-backup-status` volume, and the app
reports it on `/metrics` (see [Monitoring and alerts](#monitoring-and-alerts)).
Watch these:

- `ok` is `false`, or `error` names a step. The run failed and kept every older
  pair. Read the error, fix the cause (a full target, a wrong password file, a
  database that was down), then run `docker compose --profile backup run --rm -e BACKUP_RUN_NOW=1 backup`.
- `last_success` is older than a day. No run succeeded since then.
- `file` is the newest pair. Check it with the commands in
  [docker.md](docker.md#data-and-backups).
- `could not write the status file` in the `backup` service's log. The pair was
  written and checked, but `status.json` was not updated: the status volume is
  not writable by uid 70. `last_success` then stays at the last run that did
  write it, so `CtiparsorBackupTooOld` fires once that is more than 26 hours old.
  `backup-init` is what makes the volume writable. Its status must be
  `Exited (0)`: `docker compose --profile backup ps -a backup-init`. With the
  current `compose.yaml`, `backup` starts only after that, so this message means
  the volume's owner was changed afterwards, or the stack runs an older
  `compose.yaml`.
- No `ctiparsor_backup_*` metric on `/metrics`. No status file exists yet, or the
  app cannot read it. `CtiparsorBackupTooOld` then fires with `absent(...)`.
- The free space of `BACKUP_TARGET`. `BACKUP_KEEP` pairs take the space of
  that many dumps and archives. The backup does not check the free space
  itself: a full target makes a run fail, and the run then says so.

Routing a failure to a person is the operator's job: the status file and the
metrics are what to alert on.

## Logs

```bash
docker compose logs -f app worker
```

- The worker's log holds the pipeline's lines for each report: each runs in a
  subprocess of the worker.
- `LOG_LEVEL` (`INFO`), and `LOG_FORMAT=json` for one JSON object per line;
  `LOG_FILE` adds a rotated file ([configuration.md](configuration.md)).
- At start, a worker logs one `optional dependencies missing: ...` warning when OCR,
  `iocextract` (IPv6) or the spaCy model is absent. The reports it then processes show
  the matching stage as `degraded` in their stage report.
  Other stages report `degraded` or `failed` the same way when an embedded data file is unreadable
  (benign warning lists fail Stage 4; the revoked-id table and the ATT&CK reference pairs give `degraded`).
- `docker compose logs postgres` for the database.

### Log tags

Each line the API and the pipeline log starts with a tag in square brackets, which names
the part of the code that wrote it. The table lists every tag in `api/` and `pipeline/`.
The command-line scripts in `scripts/` print their own `[tag]` lines to the console; they
are not in the service logs and are not listed here. Lines at `DEBUG` are not shown at the
default `LOG_LEVEL=INFO`.

The examples are the messages as the code writes them; `<...>` stands for a value.

| Tag | Module | What it covers | Example | When to worry |
|---|---|---|---|---|
| `[startup]` | `api/main.py` | The API's start-up checks: the authentication mode, the default TLP, the ATT&CK release, the browser for URL capture, the process role. | `[startup] authentication is OFF (AUTH_MODE=off): single-analyst use on loopback only; ...` | An `error` line: the process has stopped. A `warning` with `AUTH_MODE=off` on a host other people can reach. |
| `[queue]` | `api/queue_loop.py` | A worker's start (its concurrency, poll, heartbeat and lease settings) and its stop request. | `[queue] worker <id> starting: max_concurrent=..., poll=...s, heartbeat=...s, lease=...s` | No `starting` line after a restart: the worker did not come up. `stop requested` without a restart: the worker is going down. |
| `[jobs]` | `api/routes/_common.py` | A report upload whose queueing raised an error: the job could not be marked failed, or it was queued anyway and the start error is only logged. | `[jobs] job <id> is queued but its start reported an error: <error>` | A `could not mark unqueued job` line: the job may stay `uploaded` with no worker to run it; delete it and upload again. |
| `[review]` | `api/routes/_common.py` | A change to a report's relationships that PostgreSQL cancelled to end a deadlock, usually with the deletion of the report, and that runs again (#1040). | `[review] create_relationship: deadlock, attempt 1/3` | `attempt 3/3`: the request was answered 503 and wrote nothing; the analyst has to send it again. |
| `[rebuild]` | `api/queue_loop.py` | An async rebuild job (`rebuild_jobs`, #1063): claim, start, outcome, drop when the job is deleted mid-build. | `[rebuild] job <id>: rebuild published (bundle_review_revision=...)` | An `error` line: the rebuild failed and the row is `failed`; the previous bundle stays served and `/bundle/status` reports `bundle_stale`. |
| `[lint]` | `api/bundle_lint_store.py` | The consistency report of a bundle (#963) that could not be stored with it. The bundle itself is stored. | `[lint] job <id>: consistency report not stored: <error>` | Any line: the review page shows no consistency report for that bundle until it is built again. |
| `[export]` | `api/routes/export.py` | An export push toward an administered OpenCTI destination (#677): enqueue, each attempt, delivered/failed. | `[export] job <id> -> <dest> attempt 1/3 failed: ...` | A `failed` after the 3rd attempt: the `export_jobs` row keeps the error and `/api/jobs/<id>/export/status` shows it. |
| `[inbox]` | `pipeline/inbox_drop.py` | The drop folder (#693), when it goes on without something: an unreadable ledger line or claim journal, a file another worker moved, a reason file with no room on the disk. | `[inbox] <claim>.meta.json is unreadable: its claim is quarantined` | Each line names a file to look at in the drop folder: a quarantined claim must be deposited again with its marking. |
| `[taxii]` | `api/routes/export.py`, `api/taxii_client.py` | A TAXII 2.1 bundle push (#1023, ADR-0137): configuration/credentials/SSRF checks, TLS verification opt-out warning, delivered batch summary, and upstream/transport failures. | `[taxii] job <id> -> collection <cid> (<n> objects, <m> batches, status=<status>, key=<sha256-prefix>)` | `TAXII_TLS_VERIFY=false` in production, unusable `TAXII_AUTH_FILE` / `TAXII_*` config (503), or repeated `push failed` warnings (502). |
| `[webhook]` | `api/webhooks.py` | A webhook delivery that failed (#684, [webhooks.md](webhooks.md)): the webhook, the event, the attempt, the reason, and when it is sent again. | `[webhook] <name>: event <id> attempt 1 again in 30 s (the receiver answered 503)` | `given up`: read `GET /api/webhooks/{name}/deliveries?state=dead`, repair the receiver, then replay. |
| `[rerun]` | `api/routes/rerun.py`, `api/worker.py` | A rerun of a report as a child job (#690): the child created from the parent, the validated `run_config_overrides` applied to the worker's environment, and the review decisions inherited from the parent. | `[rerun] job <id> rerun as <child-id> (label=..., inherit_decisions=..., overrides=...)` | A `warning` that the inherited decisions were skipped: the child's rows stay pending, which is safe. A `warning` that the stored overrides are invalid: the job fails rather than run with a value the allow-list refused. |
| `[settings]` | `api/admin_settings.py`, `api/job_process.py`, `api/queue_loop.py` | The administrable LLM settings: the revision a job's worker applied, or why it could not (#1447, ADR-0148); the revision a save wrote, with the names of its keys and never a value (#1448, ADR-0149). | `[settings] job <id>: revision <n> applied to this worker: ...`; `[settings] revision <n> saved: <key names>`; `[settings] revision <n>: its values are not readable`; `[settings] the active revision cannot be read for the diagnostic (<error>)` | `settings not applied before the pipeline import`: the analysis fails rather than run with other values than the ones it records. A save line appears once per new revision; a save of the active set logs nothing. |
| `[finalize]` | `api/worker.py` | The step that builds a report's STIX bundle from the stored rows, including rebuilds after review decisions. | `[finalize] job <id>: the rebuilt bundle failed STIX schema validation (<n> error(s)); ...` | Every `error`: the job is not completed and its bundle is not served. The `warning` lines name what the bundle goes without, or a build that was not published or not recorded. |
| `[cancel]` | `api/routes/jobs.py`, `api/worker.py`, `api/queue_loop.py` | The cancellation of a queued or processing report (#1150): the route that stores it, the subprocess that leaves without writing anything, a late result discarded over the cancel, and the queue loop's safety net terminating what is left. | `[cancel] job <id> cancelled by <name>` | A repeating `status not read` warning: the job store does not answer a running subprocess. An `ignored SIGTERM; killing it` line: the subprocess needed the kill. |
| `[auth]` | `api/auth/deps.py`, `api/auth/oidc.py`, `api/routes/auth.py` | Sign-ins that fail or are locked, identity-provider sign-ins that are refused, accounts created or re-roled by the identity provider, and a route with no permission defined. | `[auth] failed sign-in for <name>` | Many failures for one name (a guessing attempt). Any `no permission is defined`: a route answers 403 because its permission is missing. |
| `[admin]` | `api/routes/admin.py` | Each account and token change made through the admin routes: who did it and what changed. The password is never logged. | `[admin] <actor> created the <role> account <name>` | A change nobody on the team made. |
| `[audit]` | `api/audit.py` | Failures of the audit trail: a record that could not be written, or the retention that could not be applied. | `[audit] could not write an audit row (<error type>); the answer to the request is not changed` | Any line. Requests answered while it fails are not in the audit trail (see [Audit trail](#audit-trail)). |
| `[retention]` | `api/routes/jobs.py` | The sweep that deletes finished jobs older than the retention period: how many it deleted, and the jobs it could not delete. | `[retention] swept <n> job(s) older than <d>d` | A `failed to delete job` error: that job was not deleted, and its files still use disk space ([Disk](#disk)). |
| `[cleanup]` | `api/routes/jobs.py` | The removal of the files of deleted reports: a file that could not be removed (its attempt number and the error), a path dropped because it is outside the job directories, and a warning with how many files still wait ([Disk](#disk)). | `[cleanup] could not remove <path> of job <id> (attempt <n>): <error>` | Any `could not remove` line that repeats for the same path: the file stays on disk and its row stays in `job_file_cleanups`. A `pass stopped` error: the store or the filesystem failed during the retry, and the next pass runs it again. |
| `[baseline]` | `api/baseline_store.py` | STIX objects of an uploaded baseline that are dropped as invalid, so they are not used for enrichment. | `[baseline] job <id>: dropped invalid STIX object <id> (<reason>): ...` | Many drops for one job: its enrichment is built from less than was uploaded. |
| `[db]` | `api/migrate.py`, `api/db_identity.py` | Schema migrations applied at start, and the record of which PostgreSQL cluster the database is on (`db-identity.json` in the state directory). | `[db] schema version <n> applied: <name> (<ms> ms)` | A `could not record` warning: the cluster record was not written, so a later start cannot compare against it. The migration lines are normal. |
| `[health]` | `api/main.py` | `GET /api/health` found the job store unreachable, and answers 503. | `[health] job store unreachable: <error>` | Always: the Docker health check fails. Check the `postgres` service ([Health](#health)). |
| `[metrics]` | `api/routes/metrics.py` | Gaps in `/metrics`: the job store unreachable (`ctiparsor_database_up` is 0), the free disk unknown, or the backup status file unreadable. | `[metrics] job store unreachable: <error>` | Any line: the gauge for that part is missing or reads 0 ([Monitoring](#monitoring-and-alerts)). |
| `[policy]` | `api/routes/policy.py` | The policy page's last-run figures, when the stored bundle does not parse or the last run cannot be read. | `[policy] last run not read from the job store: <error type>: <error>` | The page shows "no run yet" while a run exists. |
| `[aliases]` | `pipeline/aliases.py` | An alias file that cannot be read. Names are then not merged for the whole process. | `[aliases] <file> unreadable, no alias is resolved: <error>` | Any line: the file is broken, and the report's entity names are not resolved. |
| `[mitre_db]` | `pipeline/mitre_db.py` | A file of revoked ATT&CK ids that cannot be read; revoked ids are then not replaced. | `[mitre_db] <file> unreadable, revoked ids are not replaced: <error>` | Any line. |
| `[benign]` | `pipeline/benign.py` | A warninglist or legitimate-file list that cannot be read. Without it, no list applies, or no file is marked legitimate. | `[benign] <file> unreadable, no warninglist applies: <error>` | Any line: no warninglist (or legitimate-file list) applies until the file is fixed. |
| `[corpora]` | `pipeline/detection/sync.py` | A corpus sync that failed. The browser gets the step that failed; the log gets the exception text. | `[corpora] <step>: <error text>` | A failed sync: that corpus is not updated by it. |
| `[detection]` | `pipeline/detection/` | Detection corpora: a registry that does not parse, a corpus path that is missing, a rule file skipped, and duplicate rule ids. | `[detection] corpus '<name>': path '<root>' missing — run sync_corpora first` | A missing corpus path or a skipped file: that corpus contributes no rules, or fewer. |
| `[gazetteer]` | `pipeline/stage2b_gazetteer.py` | An entity found by the gazetteer with more occurrences in the report than the mention cap: the mention list keeps the first ones and the rest are dropped (`warning`, one per entity). | `[gazetteer] <type>:<value>: <n> more mentions than the cap <cap> — truncated` | Any line: the entity's mentions are not all listed; the entity itself is kept. |
| `[attack_refs]` | `pipeline/attack_refs.py` | A group or software named by its ATT&CK id (#1395) with more occurrences in the report than the mention cap: the mention list keeps the first ones (`warning`, one per entity). | `[attack_refs] <ATT&CK id> has <n> more mentions than the cap <cap> — truncated` | Any line: the entity's mentions are not all listed; the entity itself is kept. |
| `[cyner]` | `pipeline/stage2d_cyner.py` | An entity found by CyNER with more occurrences in the report than the mention cap; the same rule as `[gazetteer]` (`warning`, one per entity). | `[cyner] <type>:<value>: <n> more mentions than the cap <cap> — truncated` | Any line: the entity's mentions are not all listed; the entity itself is kept. |
| `[gliner]` | `pipeline/stage2e_gliner.py` | An entity found by GLiNER with more occurrences in the report than the mention cap; the same rule as `[gazetteer]` (`warning`, one per entity). | `[gliner] <type>:<value>: <n> more mentions than the cap <cap> — truncated` | Any line: the entity's mentions are not all listed; the entity itself is kept. |
| `[mentions]` | `pipeline/object_mentions.py` | Mentions located in the report text for an entity that no stage located: an entity with more occurrences than the cap (`warning`, one per entity, the same rule as the stage tags above), and a quote the model cited that cannot be located, so the entity is kept with no mention (`warning`). | `[mentions] <type>:<value> has <n> more occurrences than the cap <cap> — truncated` | Any line: the entity's mentions are not all listed, or the entity has no mention because its cited quote could not be found in the report. |
| `[calibration]` | `pipeline/calibration.py` | Decided rows and proposed thresholds that are skipped: a confidence that is not a finite number, or a threshold outside 0 to 1. | `[calibration] skipping out-of-range proposed threshold <value> for (<source>, <type>)` | A count that grows from run to run: those rows are not used by calibration. |
| `[overrides]` | `pipeline/overrides.py` | The analyst's deny and promote rows: how many were loaded, and how many entities a deny row removed. | `[overrides] <n> deny / <m> promote row(s) active` | An unexpected count after a change to the rows. |
| `[thresholds]` | `pipeline/thresholds.py` | The calibrated cutoffs loaded at start. A count of 0 means the built-in thresholds apply. | `[thresholds] <n> calibrated cutoff(s) loaded` | Only when a count of 0 is not what was expected. |
| `[promotion]` | `pipeline/promotion.py` | The gazetteer terms cannot be read, so promotion candidates are not checked against them. | `[promotion] gazetteer terms unavailable, candidates not checked against them: <error>` | Any line: a candidate may duplicate a name the gazetteer already holds. |
| `[capture]` | `pipeline/web_capture.py` | Playwright is installed but does not load, so URL capture is off (`warning`); the other lines are `DEBUG`. | `[capture] Playwright is installed but does not load, URL capture is off: <error>` | The `warning`: URL sources cannot be captured until it is fixed. |
| `[anchor]` | `pipeline/stage1_ingestion.py` | Capture or HTML metadata that cannot be read for a source. `DEBUG` only. | `[anchor] HTML metadata unreadable for <file>: <error>` | Not normally: the anchor is still looked for in the other sources. |
| `[object_properties]` | `pipeline/object_properties.py` | The cited STIX object-properties pass (#975, ADR-0139): a failed per-entity question, a failed ledger annotation, and out-of-vocabulary values refused (counted, `warning`). | `[object_properties] refused <n> out-of-vocabulary value(s) for <name>` | Repeated refusals: the lexicon or the model proposes values outside the pinned STIX 2.1 vocabulary; those values are not written. |
| `[coref]` | `pipeline/coref.py` | The document-level coreference pass (#951, `COREF_RESOLUTION=llm`): a failed, empty, unparseable or off-schema LLM answer means no chain is resolved and the run continues without it (`warning`). | `[coref] answer unparseable — no chain resolved` | Any line: the document-level anaphors of that report are not resolved; chunk-level extraction is unaffected. |
| `[two-pass]` | `pipeline/stage3_llm.py` | The step-B candidate-pair scan of the two-pass relation mode (#964, `TWO_PASS_RELATIONS=true`, off by default): an entity whose mentions cannot be located in the report text is scanned with no spans, so it proposes no pair (`warning`). | `[two-pass] mention scan failed for '<value>': <error>` | Any line: that entity takes part in no candidate pair, so no two-pass relationship is proposed for it; free-form extraction (step A) is unaffected when the mode is off. |

## Audit trail

The API writes one audit record for each state-changing request under `/api/` (`POST`,
`PUT`, `PATCH`, `DELETE`), whether the request was answered or refused, and one for each
change made with `python -m api.admin`. Reads (`GET`) and `/metrics` are not recorded.
The record is written after the answer, so a refused request is recorded too.

Each record has these fields:

- `at`: when the answer was written, UTC, ISO 8601.
- `request_id`: the request id: the `X-Request-ID` header when it is well formed, else a
  new one. Null for a command-line change.
- `user_id`, `username`, `role`: the signed-in account. Null when the request was anonymous,
  and with `AUTH_MODE=off`. For a command-line change, `username` is the operating-system
  user who ran the command.
- `auth`: `session` (the web cookie), `token` (a bearer token), `none` (no valid credentials)
  or `cli` (a command-line change).
- `method`: the HTTP method. Null for a command-line change.
- `route`: the route template, for example `/api/jobs/{job_id}`. When no route matched (an
  unknown path, or a refusal before routing) it is the raw path. For a command-line change
  it is the command name, for example `create-token`.
- `target`: the path parameters as a JSON object, for example `{"job_id": "..."}`. For a
  command-line change, the account (`{"username": ...}`) or the token id (`{"token_id": ...}`).
- `status`: the HTTP status of the answer. Null for a command-line change.
- `outcome`: `ok` for 2xx and 3xx; `refused` for 401, 403, 404, 409 and 429; `error` for any
  other status. A request that failed without an answer is recorded as status 500, `error`.
- `client`: the client address as the application sees it. Behind a proxy, that is the
  proxy's address, unless the proxy's forwarded address is trusted (`FORWARDED_ALLOW_IPS`).
- `attempted`: on a sign-in only, the username typed, and only when an account of that name
  exists. A name that matches no account is never written, so a typed password cannot appear.

Never recorded: a request or response body, a query string, a header, a cookie, a token or
a password.

Where the records go:

- **A JSON line on standard output** for each record, through the logger `ctiparsor.audit`.
  It is always JSON, whatever `LOG_FORMAT` says, and has the key `"audit": true`. The log
  system of the host collects it, for example
  `docker compose logs app | grep '"audit": true'` shows the lines of the API container.
  A change made with `python -m api.admin` writes its line to standard error, because
  standard output carries the token of `create-token`.
- **A row of the table `audit_events`**, read with `GET /api/audit`.

An anonymous request refused with 401 writes a JSON line and no row, except a failed
sign-in, which has both. These lines are limited to 60 per minute and per API process, so
that a client without an account cannot fill the disk. Beyond that they are counted, and
one line gives the number in `anonymous_refusals_not_written`, with the next refusal after
the minute or when the API stops. That line has only `audit`, `at`, `outcome`, `status` and the number. The access log of the server still has one line per
request: keep a rotation on it, as `compose.yaml` does.

Retention: `AUDIT_RETENTION_DAYS` (default 365; `0` keeps every row, see
[configuration.md](configuration.md)). A row older than that is deleted. The check runs at
most once an hour, on the write of a record. CTIParsor does not delete the lines on standard
output; the retention of the log system applies to them.

A database error while a row is written is logged (`[audit] could not write an audit row`),
and the answer to the request does not change. The JSON line is still written. A line in the
log with no row in `audit_events` points at the database.

To read the table, sign in as an admin, or use an admin token:

```bash
curl -fsS -H "Authorization: Bearer ctp_..."   "http://127.0.0.1:8000/api/audit?outcome=refused&limit=50"
```

The filters are `user` (a username), `route` (a route template), `outcome` (`ok`, `refused`
or `error`), `since` and `until` (ISO 8601; `until` is exclusive) and `limit` (1 to 500, 100 by
default). The list is newest first. When more records follow, the response header
`X-Next-Cursor` holds the value for the `cursor` parameter of the next page.

The table has no link to `users`: a record keeps the user id and name it was written with.
An anonymous request refused with 401 (no session, no token) is written as a JSON line only, not as a row, so an unauthenticated client cannot fill the table; a failed sign-in (`POST /api/auth/login`, limited per address) is kept as a row. An unmatched path is cut to 256 characters.

## Monitoring and alerts

`GET /metrics` serves Prometheus text format (0.0.4). It is left out of the
API schema. It answers a client on loopback (127.0.0.0/8 or ::1), and a client
from anywhere that sends the `METRICS_TOKEN` bearer. Any other request gets
403. A request that carries `X-Forwarded-For`, `X-Real-IP` or `Forwarded` is
not taken for loopback, whatever its address: it needs the token. Behind the
`proxy` profile, nginx sets `X-Forwarded-For` on every request, so `/metrics`
asks for the token there, even from the host. A connection through Docker's
published port usually arrives from the Docker network's gateway instead, so
such a scraper needs the token. Verify the scrape first:

```bash
curl -fsS http://127.0.0.1:8000/metrics
```

A Prometheus container can reach the app over loopback if it shares the app's
network namespace (`network_mode: "service:app"` in Compose). This is not run
on the stack by the project: check the scrape before relying on it.

From another host, set `METRICS_TOKEN` in `.env` (generate it with
`openssl rand -hex 32`), and send it as a bearer. The token is accepted from
any address; without it, only loopback without a proxy header is. Serve the
scrape through the `proxy` profile (TLS), never on a plain port, since the token
travels in each request. There, nginx's password does not apply to `/metrics`
alone (its basic auth would refuse the bearer): the app's token check is that
path's gate, and with `METRICS_TOKEN` empty it refuses every scrape through
nginx. Keep the token in a file that only Prometheus reads:

```yaml
scrape_configs:
  - job_name: ctiparsor
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/ctiparsor-metrics-token
    static_configs:
      - targets: ["cti.example.org:443"]
```

Use the same value as `METRICS_TOKEN` in the file. `/metrics` accepts only that
token or a loopback client, whatever `AUTH_MODE` is: an API token (`ctp_…`) is
not accepted there.

The endpoint answers while the database is down: `ctiparsor_database_up` is
0, and the metrics that need the database are left out.

| Metric | Meaning |
|---|---|
| `ctiparsor_jobs{status}` | jobs per status (every status is listed, at 0 when none) |
| `ctiparsor_failed_jobs` | jobs in status `failed` |
| `ctiparsor_jobs_with_degraded_stages` | jobs whose stage report holds a `degraded` stage (it ran, on incomplete input: a missing optional dependency, pages OCR could not read) |
| `ctiparsor_jobs_with_failed_stages` | jobs whose stage report holds a `failed` stage |
| `ctiparsor_jobs_with_partial_reads{stage}` | jobs whose stage report holds a `partial_reads` entry for that stage — a bound made the stage read the document only in part (#940, ADR-0110); every stage id is listed, at 0 when none |
| `ctiparsor_oldest_queued_job_age_seconds` | age of the oldest `queued` job; 0 when the queue is empty |
| `ctiparsor_queued_jobs{priority}`, `ctiparsor_oldest_queued_job_age_by_priority_seconds{priority}` | `queued` jobs of each priority (`low`, `normal`, `high`), and the age of the oldest; 0 when there is none |
| `ctiparsor_workers{state}` | worker loops: `busy`, `idle`, `stale` (the rule of `GET /api/queue/status`) |
| `ctiparsor_bundles{validation}` | stored STIX bundles per Stage 5 verdict: `validated`, `unverified` (the JSON schemas were missing), `unknown` (no verdict stored) or `invalid` (refused, not served); every label is listed, at 0 when none — an installation without the schemas sees its `unverified` series (ADR-0111, #930) |
| `ctiparsor_bundle_lint_findings{rule}` | [consistency findings](stix-output.md#bundle-consistency-checks-963) of the stored bundles, per rule, those of a refused bundle excluded; every rule is listed, at 0 when none. No name and no id of a report is in it |
| `ctiparsor_bundles_linted` | stored bundles whose consistency report was written with them (a bundle stored before this version has none until it is rebuilt) |
| `ctiparsor_database_up` | 1 when PostgreSQL answers `SELECT 1`, else 0 |
| `ctiparsor_state_dir_free_bytes`, `ctiparsor_state_dir_total_bytes` | free and total bytes of the filesystem holding the state directory |
| `ctiparsor_backup_last_attempt_ok` | 1 when the last backup attempt succeeded, 0 when it failed; absent without a status file |
| `ctiparsor_backup_last_success_timestamp_seconds` | Unix time of the last successful backup; absent until one succeeds |

The alert rules are in `docs/monitoring/ctiparsor.rules.yml`. Each alert below
names its rule. Routing the alerts to people (Alertmanager, mail, chat) is the
operator's to set up.
The failure cases that check these alerts, and the restore drill, are in [1.0-failure-recipe.md](releases/1.0-failure-recipe.md).
A versioned Grafana dashboard of the same metrics is in
[docs/monitoring/ctiparsor.dashboard.json](monitoring/ctiparsor.dashboard.json)
— see *Grafana dashboard and monitoring profile* below.

### No live worker

`CtiparsorNoLiveWorker`: no worker loop is `busy` or `idle` for 5 minutes.
Queued reports do not run. Check `docker compose ps worker` and
`docker compose logs worker`; the *Health* and *The queue and its workers*
sections say what the worker's state and log mean. A worker container that
exits is restarted by Docker; one that is `unhealthy` is not.
Confirm on `/metrics`: `ctiparsor_workers{state=~"busy|idle"}` at 0, or
`GET /api/queue/status` with no `busy`/`idle` worker. Not this alert when one
worker is `busy` on a long report: the queue is running, only slow.

### Queue wait too long

`CtiparsorQueueWaitTooLong`: the oldest queued report has waited more than
30 minutes (`ctiparsor_oldest_queued_job_age_seconds` above 1800), for 5
minutes. Look at `worker_summary.idle_slots` in `GET /api/queue/status`. Zero
slots with busy workers means the reports are running and the queue is simply
long. Free slots with no progress means a worker is stuck: its log names the
report. Confirm the age held for the rule's 5 minutes
(`ctiparsor_oldest_queued_job_age_seconds` above 1800 on `/metrics`). Not this
alert when every worker is busy: a long queue with no free slot is
throughput, not a stall.

### Failed reports rising

`CtiparsorFailedJobsRising`: more than 3 more jobs are in status `failed` than
an hour ago. The rule is net of requeues and deletions. Read the reason of each
recent failure, as in *Failed reports* above. Confirm with
`delta(ctiparsor_failed_jobs[1h])` on `/metrics`. Not this alert when failures
were requeued or deleted within the same hour: the rule nets both out.

### Database down

`CtiparsorDatabaseDown`: `ctiparsor_database_up` is 0 for 1 minute.
`GET /api/health` returns 503 in the same case. Check `docker compose ps
postgres` and `docker compose logs postgres`, then the app's log
(`[health] job store unreachable`). Confirm both signals agree. Not this alert
during a planned Postgres restart shorter than the rule's 1 minute.

### Disk nearly full

`CtiparsorDiskNearlyFull`: free space under the state directory is below 10 %
of the filesystem, or below 2 GiB, for 10 minutes. Nothing here deletes data
by itself, except `JOB_RETENTION_DAYS` if it is set. Find the largest items
with the table in *Disk* above.

The alert was checked on 2026-11-13 on a 4 GiB dedicated filesystem filled to
1 GiB free: it held for its 10 minutes and cleared after the filler was removed
([failure recipe run of 2026-11-13](releases/1.0-failure-recipe.md#run-of-2026-11-13-on-3c4fd6c-ops-qualification-710)).
Confirm the fraction, not the directory: `ctiparsor_state_dir_free_bytes /
ctiparsor_state_dir_total_bytes` below 0.10 on `/metrics`. Not this alert when
another mount sharing the disk (the backup target, say) is the one full: the
metric measures the state directory's own filesystem only.

### Backup too old

`CtiparsorBackupTooOld`: the last successful backup is more than 26 hours old,
or no backup has been reported (the metric is absent). An absent metric means
the `backup` service has not written its status file: it is not started
(`docker compose --profile backup up -d backup`), or it has no volume. An
installation that runs no scheduled backup gets this alert too; run the
backup or leave the rule out. The status file holds the timestamps:
`docker compose --profile backup logs backup`. Confirm the distinction: an
absent `ctiparsor_backup_last_success_timestamp_seconds` means the `backup`
service never reported (not started, or no volume), and the rule fires on that
too. Not this alert when you run backups on your own schedule: adjust the 26 h
or leave the rule out.

### Backup failed

`CtiparsorBackupLastAttemptFailed`: the last backup attempt reported
`ok: false`. The `error` field of the status file says why, and the older
backups are kept. Fix the cause (the target path, the disk, the database
password) and run the backup again with `BACKUP_RUN_NOW=1`. Confirm
`ctiparsor_backup_last_attempt_ok` is 0 on `/metrics`. Not this alert when the
failure was a one-off and the next scheduled run succeeded: the metric reports
the last attempt only.

### Grafana dashboard and monitoring profile (#945)

[docs/monitoring/ctiparsor.dashboard.json](monitoring/ctiparsor.dashboard.json)
is a versioned Grafana dashboard built ONLY on the metrics of `/metrics` above:
queue and oldest queued age, workers by state, failed jobs (level and 1 h
delta), degraded/failed stages, partial reads by stage, bundle verdicts,
database, free disk, and the age/result of the last backup. Import it into any
Grafana 10.2+ (it declares `schemaVersion` 39 and the Prometheus datasource
uid `prometheus`), or run the ready-made stack on a connected host.
Create the admin password file once. Keep it private and readable by the
container's UID 472. For rootful Docker on Linux without user namespace
remapping, the corresponding host UID is 472. With other mappings, adjust
the ownership below to match the mapped UID.

```bash
mkdir -p .secrets && umask 077
# First start only. Keep an existing password file and data volume.
if [ ! -f .secrets/grafana_admin_password ]; then
  openssl rand -hex 32 > .secrets/grafana_admin_password &&
    sudo chown 472:472 .secrets/grafana_admin_password || exit 1
fi
docker compose --profile monitoring build prometheus grafana
docker compose --profile monitoring up -d
# Grafana on http://127.0.0.1:3000 (loopback only), admin user + that password
```

Prometheus shares the app's network namespace and scrapes `GET /metrics` on
loopback, so it needs no `METRICS_TOKEN` and publishes no port; it loads
`docs/monitoring/ctiparsor.rules.yml` and evaluates the alerts. Grafana is
provisioned with the Prometheus datasource and the dashboard. Compose builds
both services from [digest-pinned bases](../docker/patched/Dockerfile).

Prometheus asks for no password, so it does not listen on every interface of
the `app` container. It listens on the address of the `monitoring` network,
which only `app` and Grafana join, at `http://prometheus:9090`. The other
containers (`worker`, `capture-proxy`, `ollama`, `proxy`) cannot reach it.
A Grafana of yours that read `http://app:9090` must join that network and use
the new address. The series describe the queue, the jobs, the disk and the backups, not report
content. The admin API is not enabled, and nothing is published on the host.
The first build needs [network access](docker.md#refreshing-service-images)
and time to compile Prometheus. **Experimental** (ADR-0122): the profile is
off by default, outside the supported perimeter, and its ports, provisioning
and digests may change without a migration note.

`tests/test_monitoring_consistency.py` keeps the three files honest against
the code: it scrapes the real `/metrics` (bounded read) and fails if a metric
cited by the dashboard or by a rule is not exported, if an alert has no runbook
or points at a section that does not exist, or if `/metrics` is unavailable or
empty. Renaming a metric in the API without updating the files fails the build.

**Metrics noticed missing while building the dashboard** (listed here, NOT
added in this PR — they need an API change, out of scope for #945): LLM calls
per report (count, duration, errors, truncated answers — `pipeline/llm_stats.py`
tracks them per run but `/metrics` does not export them), per-stage duration
and per-stage failure RATE (only job counts with degraded/failed stages are
exported, not how long a stage took or how often it fails), and a queue-wait
histogram (only the oldest age is exported).

**Checked locally on 2026-12-14** against the API started on `127.0.0.1:8030`
(feature branch, job store `ctiparsor_f945`): the full `/metrics` output was
3 631 bytes and 13 families; every metric cited by the dashboard and by the
rules is among them. The two backup alerts were exercised by rewriting the
backup status file between scrapes: no status file → both `ctiparsor_backup_*`
metrics absent, so `CtiparsorBackupTooOld` fires on `absent(...)`;
`ok: false` → `ctiparsor_backup_last_attempt_ok 0`, the condition of
`CtiparsorBackupLastAttemptFailed`; `last_success` 30 h old → age 108 000 s >
93 600 s, the condition of `CtiparsorBackupTooOld`; `ok: true` just now →
neither fires. A request carrying `X-Forwarded-For` without the token gets 403.
`docker compose --profile monitoring config` validates (RC 0) and the profile
adds only `prometheus` and `grafana` to the default four services. The profile
was also started once locally on 2026-12-14 (`up -d --no-deps` of the three
services, app pointed at a throwaway PostgreSQL): Prometheus shared the app's
network namespace and scraped `127.0.0.1:8000` with no token (target `up`),
loaded all 7 rules of `ctiparsor.rules.yml`, and evaluated them
(`CtiparsorNoLiveWorker` went `pending` — no worker was running, as expected);
Grafana 11.6.6 served on `127.0.0.1:3000` only, provisioned the `prometheus`
datasource (`http://app:9090`, default) and the dashboard
(`ctiparsor-operations`, schemaVersion 39, 18 panels), and answered PromQL
queries through it (`ctiparsor_database_up`, `sum by (status) (ctiparsor_jobs)`,
`ctiparsor_backup_last_attempt_ok`, `ALERTS`); anonymous access and a wrong
password both got 401, the admin password came only from
`.secrets/grafana_admin_password`. Note for operators: Grafana applies that file
at first initialization of its data volume — create the file before the first
`up`, not after. The current builds use Prometheus v3.17.0
and Grafana 13.4.1; the exercise above ran on the versions pinned when #945
shipped (Prometheus v3.5.1, Grafana 11.6.6). On Grafana 13.4.1 the provisioned
datasource and dashboard were loaded again (2026-12-24, #1465); the PromQL
queries and the alert rules have not been re-run on 13.4.1/v3.17.0.

**Grafana plugins.** The supplied dashboard only needs Prometheus. The build
copies its signed plugin unchanged from Grafana's full `distroless` image
into `distroless-slim` of the same version. Signature checks stay enabled.
Grype can still report findings in this plugin. Neither image has a shell.
Use the Grafana CLI directly, for example
`docker compose exec grafana grafana cli admin reset-admin-password --password-from-stdin`.

**Restoring the full Grafana image on a connected host.** If a custom
dashboard needs other bundled data sources, such as Loki or MySQL, save
the following as `grafana-full.yaml` next to `compose.yaml`. Keep the image
reference in sync with the `grafanaplugins` stage on each upgrade.

```yaml
services:
  grafana:
    build: !reset null
    image: grafana/grafana:13.4.1-distroless@sha256:f7c88e29d25c4fa73c4fdce494830fa7141a7ade75d1afcb03df277590eddf4c
    pull_policy: missing
```

From the same Compose project, use both files on each invocation. If you
already use other override files, include their `-f` arguments before
`-f grafana-full.yaml`. Check the merged configuration before starting.

```bash
docker compose -f compose.yaml -f grafana-full.yaml --profile monitoring config --quiet
docker compose -f compose.yaml -f grafana-full.yaml --profile monitoring build prometheus
docker compose -f compose.yaml -f grafana-full.yaml --profile monitoring up -d
```

The override preserves `grafana-data`, the password file, provisioning and
the loopback binding. It restores the other plugins and their exposure.
The project's scan and offline bundle cover the supplied build. To switch
back, drop `-f grafana-full.yaml`, rebuild both services and run `up -d`
as above. Keep the same project name and volumes.

## OpenCTI export (#677, ADR-0118)

An analyst pushes a report's **validated** STIX bundle to an administered OpenCTI
destination; every push is a row of the `export_jobs` ledger. The manual scripts
(`scripts/opencti_import_bundle.py` and friends) stay for offline checks against the
throwaway instance; the in-app flow is the route below.

### Configure once (admin)

1. Put the OpenCTI API token in a file the app can read, `chmod 600` — the export
   refuses the file otherwise — and point `OPENCTI_TOKEN_FILE` at it. Under Docker,
   mount it like the database password (`./.secrets/opencti_token:/run/secrets/opencti_token:ro`,
   already in compose.yaml) and set `OPENCTI_TOKEN_FILE=/run/secrets/opencti_token`.
   The token is never in an env var, git, or a log line.
2. Register the destination (admin role):

   ```
   POST /api/export/destinations
   {"name": "prod", "url": "https://opencti.example.org", "max_tlp": "AMBER", "max_pap": "AMBER"}
   ```

   The URL must be `https` (plain http only for a dev-allowlisted loopback host —
   see below) and every address its name resolves to must be public; the same check
   runs again at each export and each redirect. `max_tlp` and `max_pap` are the ceilings: a job more
   restrictive than one of them is refused (409, fail-closed). `max_pap` is `AMBER` when
   absent, and for a destination registered before it existed: to accept PAP:RED reports,
   delete the destination and register it again with `"max_pap": "RED"`. A report without a
   PAP is not refused for it. `GET`/`DELETE
   /api/export/destinations[/{name}]` list and remove them.

### Export (analyst)

```
POST /api/jobs/{job_id}/export/opencti   {"destination": "prod"}
```

- 409 when the job has no bundle yet or Stage 5's schemas refused it (ADR-0084), or
  the job's TLP is above the destination's `max_tlp`, or its PAP above `max_pap`. The markings
  written in the bundle count too.
- 503 when `OPENCTI_TOKEN_FILE` is unset, unreadable, group/other-readable, or empty.
- The answer is the ledger row: `status` (`delivered`), `idempotency_key` (sha256 of
  the bundle bytes pushed), `attempts`, `result` (the per-object import result:
  how many objects were imported, skipped or refused by OpenCTI — a partial result,
  refusals listed). Pushing the same bundle again to the same destination answers
  the same record without sending anything; a push through another destination
  re-imports every object, which OpenCTI upserts by STIX id — no duplicates.
- If the destination cannot be reached, the push is retried at most
  `OPENCTI_MAX_ATTEMPTS` (3) times with backoff (`OPENCTI_RETRY_BACKOFF_S`), then the
  route answers 502 with the `failed` row — never silently. A push a dead process
  left mid-flight is marked `failed` ("interrupted") by the next export call.
- `GET /api/jobs/{job_id}/export` (reader) lists the ledger of a job.
- 404 when the report was deleted at the same moment. If that happened during a push,
  `detail` says that objects may already be in the destination: the push in progress is
  not interrupted, no other attempt is made, and the ledger row goes with the report. The
  audit trail keeps the request as refused (404); an `[export]` warning in the log says
  whether the push was delivered. Deleting a report removes nothing from OpenCTI.

The bundle is sent exactly as stored, hostile content included: OpenCTI is the one
that must escape what it renders. The route is a `POST /api/...`, so it appears in
the audit trail; audit records never hold a body, cookie or token.

### Dev against the throwaway OpenCTI

`docker/opencti-test/compose.yaml` publishes the platform on `127.0.0.1:4000` over
plain http. With the API running on the same host:

```
OPENCTI_DEV_ALLOWLIST=127.0.0.1     # loopback only, never in production
OPENCTI_TOKEN_FILE=<file with OPENCTI_ADMIN_TOKEN from docker/opencti-test/.env, chmod 600>
POST /api/export/destinations  {"name": "opencti-test", "url": "http://127.0.0.1:4000", "max_tlp": "RED"}
```

The allowlist only ever admits hosts that resolve to loopback; inside the app
container it stays empty and destinations must be public https URLs (the destination
is reached through the `frontend` network, the only egress one).

### Knobs

`OPENCTI_TIMEOUT_S` (30, connect capped at 10 s), `OPENCTI_MAX_RESPONSE_BYTES`
(10 MiB, enforced while streaming, Content-Length never trusted),
`OPENCTI_MAX_REDIRECTS` (5), `OPENCTI_MAX_BUNDLE_BYTES` (32 MiB),
`OPENCTI_STALE_EXPORT_S` (300, after which a mid-push row is "interrupted"),
`OPENCTI_MAX_RESULT_CHARS` (65536, cap on the stored result JSON).
