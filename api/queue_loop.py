"""Job-queue supervisor (ADR-0046).

Claims `queued` jobs from the `jobs` table, runs each in the isolated
subprocess that `api.worker._spawn_job` starts, heartbeats the rows it owns,
and requeues jobs whose lease expired.  It also keeps its own row in
`worker_heartbeats`, busy or idle, so that GET /api/queue/status lists every
loop that runs (ADR-0094 item 7).  One loop per process: the same loop
serves an API process in role `all` (a background thread, the host-install
default) and a worker container in role `worker` (foreground,
`python -m api.queue_loop`).  In role `api` no loop runs and the routes only
enqueue.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import selectors
import signal
import socket
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from api.cgroup_memory import warn_if_memory_short
from api.db import (
    EVENT_BUNDLE_BUILDING,
    EVENT_BUNDLE_READY,
    EVENT_DONE,
    EVENT_STAGE,
    _insert_progress_event,
    _lock,
    emit_progress,
    get_conn,
    now_iso,
    transaction,
)
from api.db_backend import backend_from_url
from api.logging_config import error_text, get_logger, one_line, setup_logging
from pipeline import __version__
from pipeline.env_flags import env_bounded, env_float, env_int
from pipeline.redact import redact

logger = get_logger(__name__)

HEARTBEAT_S = env_int("WORKER_HEARTBEAT_S", default=30)
LEASE_TIMEOUT_S = env_int("WORKER_LEASE_TIMEOUT_S", default=180)
# How often the loop re-reads the status of the jobs it runs, to stop the subprocesses of the
# ones cancelled meanwhile (#1150), and how long it waits for a terminated subprocess before
# killing it.
STOP_CHECK_S = 5.0
STOP_JOIN_S = 5.0
# A run that wrote its own result may take this long to exit before the loop stops it (#1831).
FINISH_GRACE_S = 60.0
# A job whose lease expired is requeued while it has been claimed fewer times than this (ADR-0097 item 20).
JOB_MAX_ATTEMPTS = env_int("JOB_MAX_ATTEMPTS", default=3)
# A rebuild whose lease expired is requeued while it has been claimed fewer times than this (#1063).
REBUILD_MAX_ATTEMPTS = env_int("REBUILD_MAX_ATTEMPTS", default=3)
# The rebuilds one loop runs at a time: each one builds a whole bundle in this process.
REBUILD_MAX_CONCURRENT = env_bounded("REBUILD_MAX_CONCURRENT", 1, 1, 16)
POLL_S = env_float("WORKER_POLL_S", default=2.0)
DRAIN_S = env_int("WORKER_DRAIN_S", default=60)
# How often to check for expired jobs (JOB_RETENTION_DAYS, api/routes/jobs.py).
# A DB query on every ~2s poll tick would be wasteful for something that only
# needs to run a few times a day; this is a separate, much coarser interval.
RETENTION_SWEEP_S = env_int("JOB_RETENTION_SWEEP_S", default=3600)
# /tmp is the container's own tmpfs; touch_alive never follows a symlink there.
ALIVE_FILE = Path(os.getenv("WORKER_ALIVE_FILE", "/tmp/ctiparsor-worker.alive"))  # noqa: S108 — see above
WORKER_ID = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
_VALID_ROLES = ("all", "api", "worker")
# A loop that stops cleanly deletes its worker_heartbeats row; one that crashed
# leaves it, listed `stale` by GET /api/queue/status.  Every running loop
# deletes, at each heartbeat, the rows silent for longer than this: twenty
# leases at the defaults, so a crash stays listed long after its jobs were
# requeued, and a worker that crashes over and over (a new id at each restart)
# leaves at most an hour of rows.  What happened before is in the logs.
WORKER_ROW_RETENTION_S = 3600
# A worker publishes its LLM diagnostic (worker_diagnostics, #1442) this often when
# nothing asked for one; the API's refresh request is read at most this often.
DIAGNOSTIC_PUBLISH_S = 300
DIAGNOSTIC_REQUEST_CHECK_S = 2.0
# After a computation or a publication that failed, the wait before the next try: a
# pending request would otherwise run the probes again at every check.
DIAGNOSTIC_RETRY_S = 30.0
# The API's inference test (#1445) is looked for at most this often; it runs on its own thread.
INFERENCE_CHECK_S = 2.0
#: How often a loop looks for a webhook to send (#684).
WEBHOOK_CHECK_S = 5.0

JOB_NOTIFY_CHANNEL = "ctiparsor_job_queued"
REBUILD_NOTIFY_CHANNEL = "ctiparsor_rebuild_queued"
# Server-side PostgreSQL timestamp formatted as ISO-8601 UTC so every claim,
# lease, and heartbeat agrees on one clock regardless of worker skew (#1062).
_PG_NOW_ISO = "to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"+00:00\"')"

if LEASE_TIMEOUT_S < 3 * HEARTBEAT_S:
    logger.warning("A lease shorter than three heartbeats requeues jobs that are still running")


def role() -> str:
    """`all`, `api` or `worker` from CTIPARSOR_ROLE, read on every call.

    Empty means `all`; an unknown value is logged and treated as `all`, which
    is the behaviour a host install had before roles existed.
    """
    raw = os.getenv("CTIPARSOR_ROLE", "").strip().lower()
    if not raw:
        return "all"
    if raw not in _VALID_ROLES:
        logger.warning(f"Unknown CTIPARSOR_ROLE={raw!r}; falling back to 'all'")
        return "all"
    return raw


def count_queued() -> int:
    """How many jobs wait in the queue (0, with a warning, if the store is unreachable)."""
    try:
        conn = get_conn()
        cur = conn.execute("SELECT COUNT(*) FROM jobs WHERE status='queued'")
        row = cur.fetchone()
        return int(row[0]) if row else 0
    except Exception as exc:
        logger.warning("Failed to count queued jobs: %s", _safe_error(exc))
        return 0


def lease_cutoff(now: datetime | None = None) -> str:
    """The ISO timestamp before which a `heartbeat_at` means the lease has expired."""
    if now is None:
        now = datetime.now(timezone.utc)
    return (now - timedelta(seconds=LEASE_TIMEOUT_S)).isoformat()


# The worker_id this loop wrote when it claimed the job being launched.  _kick_locked sets it around the
# spawn call; api.worker._spawn_job passes it to the child instead of the owner the row carries by then, and
# abandons the launch when the row is no longer this claim's (#491).
claimed_by: ContextVar[str | None] = ContextVar("claimed_by", default=None)


_URL_CREDENTIALS_RE = re.compile(r"(?<=//)[^/\r\n@]+(?=@)")
# A backslash only ever starts an escape: `[^'\\]` keeps the quoted branch unambiguous, so an
# unterminated `'\&\&...` is rejected in linear time, not exponential (CodeQL py/redos).
_CONNINFO_PASSWORD_RE = re.compile(r"(?i)(\bpassword\s*=\s*)(?:'(?:\\.|[^'\\])*'|\S+)")


def _url_passwords(url: str) -> list[str]:
    """Extract password candidates (raw, parsed, unquoted) from a DB URL without raising."""
    passwords: list[str] = []
    if "://" in url:
        after_scheme = url.split("://", 1)[1]
        authority = after_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in authority:
            userinfo = authority.rsplit("@", 1)[0]
            if ":" in userinfo:
                raw_pw = userinfo.split(":", 1)[1]
                if raw_pw:
                    passwords.append(raw_pw)
                    decoded = unquote(raw_pw)
                    if decoded:
                        passwords.append(decoded)
    with contextlib.suppress(ValueError):
        parsed = urlsplit(url)
        if parsed.password:
            passwords.append(parsed.password)
            decoded = unquote(parsed.password)
            if decoded:
                passwords.append(decoded)
    return passwords


def _redact_secrets(text: str, *urls: str | None) -> str:
    """Redact DATABASE_URL (raw/repr), extracted passwords, and URL/conninfo credentials."""
    candidates: list[str] = [u for u in urls if u]
    db_mod = sys.modules.get("api.db")
    db_url = getattr(db_mod, "DATABASE_URL", None) if db_mod is not None else None
    if isinstance(db_url, str) and db_url:
        candidates.append(db_url)
    env_url = os.getenv("DATABASE_URL")
    if env_url:
        candidates.append(env_url)

    seen_urls: set[str] = set()
    for raw_url in candidates:
        for variant in (raw_url, raw_url.strip()):
            if not variant or variant in seen_urls:
                continue
            seen_urls.add(variant)
            text = text.replace(variant, "<redacted DATABASE_URL>")
            text = text.replace(repr(variant), "<redacted DATABASE_URL>")
            for pw in sorted(set(_url_passwords(variant)), key=len, reverse=True):
                text = text.replace(f'"{pw}"', '"<redacted>"')
                text = text.replace(f"'{pw}'", "'<redacted>'")
                text = text.replace(repr(pw), "<redacted>")
                if len(pw) >= 4:
                    text = text.replace(pw, "<redacted>")

    text = _URL_CREDENTIALS_RE.sub("<redacted>", text)
    return redact(_CONNINFO_PASSWORD_RE.sub(r"\1<redacted>", text))


def _safe_error(exc: BaseException, *, url: str | None = None) -> str:
    """Format *exc* as a single, bounded log string with DB URLs and credentials redacted.

    An error PostgreSQL sent is given without its text, which can quote the row (#1576).
    """
    if getattr(exc, "sqlstate", None):
        return error_text(exc)
    return one_line(_redact_secrets(f"{type(exc).__name__}: {exc}", url))


class ClaimLost(RuntimeError):
    """The job was reclaimed or requeued between its claim and its launch: the launch is abandoned."""


def _notify(conn: Any, channel: str) -> None:
    """Send an empty-payload PostgreSQL NOTIFY on *channel* using *conn*.

    Wrapped safely so a non-PostgreSQL test double or transient notify failure
    never aborts the caller's operation.
    """
    try:
        conn.execute("SELECT pg_notify(?, '')", (channel,))
    except Exception as exc:
        logger.debug("pg_notify(%s) skipped: %s", channel, _safe_error(exc))


def notify_job_queued(conn: Any) -> None:
    """Notify listening workers that a job is queued."""
    _notify(conn, JOB_NOTIFY_CHANNEL)


def notify_rebuild_queued(conn: Any) -> None:
    """Notify listening workers that a rebuild is pending."""
    _notify(conn, REBUILD_NOTIFY_CHANNEL)


_CLAIM_JOB_SQL = (
    "WITH next_job AS ("
    " SELECT id"
    " FROM jobs"
    " WHERE status = 'queued'"
    " ORDER BY COALESCE(queue_from, created_at) ASC, id ASC"   # queue_from: the priority (#683)
    " FOR UPDATE SKIP LOCKED"
    " LIMIT 1"
    ") "
    "UPDATE jobs "
    "SET status = 'processing',"
    " worker_id = ?,"
    f" heartbeat_at = {_PG_NOW_ISO},"
    f" updated_at = {_PG_NOW_ISO},"
    " attempts = attempts + 1 "
    "FROM next_job "
    "WHERE jobs.id = next_job.id "
    "RETURNING jobs.id, jobs.original_filename"
)

_CLAIM_REBUILD_SQL = (
    "WITH next_rebuild AS ("
    " SELECT job_id"
    " FROM rebuild_jobs"
    " WHERE status = 'pending'"
    " ORDER BY created_at ASC, job_id ASC"
    " FOR UPDATE SKIP LOCKED"
    " LIMIT 1"
    ") "
    "UPDATE rebuild_jobs "
    "SET status = 'running',"
    " worker_id = ?,"
    f" heartbeat_at = {_PG_NOW_ISO},"
    " attempts = attempts + 1 "
    "FROM next_rebuild "
    "WHERE rebuild_jobs.job_id = next_rebuild.job_id "
    "RETURNING rebuild_jobs.job_id, rebuild_jobs.requested_revision, rebuild_jobs.quick, rebuild_jobs.mode"
)


def _fail_job_if_still_processing(job_id: str, error: str) -> bool:
    """Mark a job as failed, but only while its row still says processing (#1150).

    The claim put the job in `processing`; a cancel committed between that and this write keeps
    its cancelled status and its done event -- the failure path must not resurrect the job as
    failed over a cancel.  Returns whether the failure was written."""
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                cur = conn.execute(
                    # The lease goes with the status, as on every other exit: a failed row that kept its worker_id
                    # could be stamped back to processing by a live subprocess of the same worker (#1563).
                    "UPDATE jobs SET status='failed', worker_id=NULL, heartbeat_at=NULL, updated_at=? "
                    "WHERE id=? AND status='processing'",
                    (now_iso(), job_id),
                )
                if (cur.rowcount or 0) == 1:
                    _insert_progress_event(conn, job_id, EVENT_DONE, {"status": "failed", "error": error})
                    return True
    logger.info(f"[cancel] job {one_line(job_id)}: no longer processing - the failure was not written "
                "(cancelled #1150, deleted, or reclaimed)")
    return False


def claim_next_queued(worker_id: str = WORKER_ID) -> tuple[str, str, str] | None:
    """Claim the next queued job for *worker_id*: (job_id, file_path, original_filename), or None.

    The next one is the oldest, once a priority has moved its place (pipeline/queue_priority.py).

    Uses an atomic CTE with ``FOR UPDATE SKIP LOCKED`` so concurrent workers
    never contend on the same row.  A job whose uploaded file is gone is marked
    failed and skipped.
    """
    _MAX_CLAIM_ATTEMPTS = 10
    try:
        for _ in range(_MAX_CLAIM_ATTEMPTS):
            conn = get_conn()
            row = conn.execute(_CLAIM_JOB_SQL, (worker_id,)).fetchone()
            if not row:
                return None

            job_id, original_filename = row[0], row[1]

            from api.worker import _upload_path_for

            file_path = _upload_path_for(job_id)
            if file_path is None:
                _fail_job_if_still_processing(job_id, "uploaded file is missing")
                continue

            # Every other status transition in this module pairs a DB write
            # with an emit_progress call; this one didn't, so a client polling
            # the SSE stream saw the queue wait end with no event -- the UI
            # kept showing stale "queued, position N" until the subprocess's
            # own first stage event arrived, which can be tens of seconds
            # away during a model cold start. No `stage` number: this isn't
            # one of the 5 pipeline stages, and ProgressModal.tsx uses a
            # present `stage` key to drive its 1-5 stage tracker.
            emit_progress(job_id, EVENT_STAGE, {"label": "Processing started"})
            return (job_id, file_path, original_filename)

        logger.warning("Failed to claim next queued job after 10 attempts")
        return None
    except Exception as exc:
        logger.error("Exception in claim_next_queued: %s", _safe_error(exc))
        return None


def requeue_orphans(*, unconditional: bool = False, exclude_ids: Iterable[str] = ()) -> int:
    """Put orphaned `processing` jobs back in the queue; returns how many.

    Lease-based by default: only rows whose heartbeat is older than
    WORKER_LEASE_TIMEOUT_S (or missing) on PostgreSQL server time are touched,
    so a job another worker is running stays with it.  `unconditional=True`
    resets every `processing` row — correct only in role `all`, where no other
    process can be running one.  `exclude_ids` (the calling loop's running_ids,
    #1227) are never touched: during a database outage their heartbeats failed,
    so their lease looks expired, and requeueing them would let kick() reclaim
    them with the same worker_id and start a second subprocess on the same job.
    """
    exclude = [str(j) for j in exclude_ids]
    not_in = f" AND id NOT IN ({','.join('?' * len(exclude))})" if exclude else ""
    try:
        conn = get_conn()
        if unconditional:
            where = "status='processing'" + not_in
            params: tuple = tuple(exclude)
        else:
            where = (
                "status='processing' AND "
                "(heartbeat_at IS NULL OR heartbeat_at::timestamptz < NOW() - make_interval(secs => ?))"
                + not_in
            )
            params = (LEASE_TIMEOUT_S, *exclude)

        # A job already claimed JOB_MAX_ATTEMPTS times is failed, not requeued
        # (ADR-0097 item 20).  Quarantine runs first: a row it fails has left
        # `processing`, so the requeue below cannot take it back.  Each UPDATE
        # is one statement, so the rows returned are exactly the rows it changed
        # (a SELECT before it could list a row another loop had just taken over).
        # Each changed row gets its own `done` event -- every other status
        # transition in this module pairs a DB write with one -- written in
        # the same transaction as the status.
        with transaction(conn):
            quarantined = conn.execute(
                f"UPDATE jobs SET status='failed', worker_id=NULL, heartbeat_at=NULL, updated_at={_PG_NOW_ISO} "
                f"WHERE {where} AND attempts >= ? RETURNING id, attempts",
                (*params, JOB_MAX_ATTEMPTS),
            ).fetchall()
            for row in quarantined:
                jid, attempts = row[0], row[1]
                message = f"quarantined after {attempts} attempts (JOB_MAX_ATTEMPTS)"
                logger.warning(f"Job {jid} {message}")
                _insert_progress_event(conn, jid, EVENT_DONE, {"status": "failed", "error": message})

        with transaction(conn):
            cur = conn.execute(
                f"UPDATE jobs SET status='queued', worker_id=NULL, heartbeat_at=NULL, updated_at={_PG_NOW_ISO} "
                f"WHERE {where} AND attempts < ? RETURNING id",
                (*params, JOB_MAX_ATTEMPTS),
            )
            ids = [r[0] for r in cur.fetchall()]
            count = len(ids)
            if count > 0:
                notify_job_queued(conn)
        if count > 0:
            logger.info(
                f"Requeued {count} orphaned job(s) "
                f"({'unconditional' if unconditional else 'lease expired'})"
            )
            for jid in ids:
                emit_progress(jid, EVENT_STAGE, {"label": "Requeued after a restart"})
        return count
    except Exception as exc:
        logger.error("Exception in requeue_orphans: %s", _safe_error(exc))
        return 0


def claim_next_rebuild(worker_id: str = WORKER_ID) -> tuple[str, int, bool, str | None] | None:
    """Claim the oldest pending rebuild for *worker_id*: (job_id, requested_revision, quick, mode), or None.

    Uses an atomic CTE with ``FOR UPDATE SKIP LOCKED``.  Coalescing is by the
    primary key: one row per job, and the POST /finalize upsert keeps the
    highest `requested_revision` on it, so the row claimed here is the one
    every request for that job was merged into.
    """
    try:
        conn = get_conn()
        row = conn.execute(_CLAIM_REBUILD_SQL, (worker_id,)).fetchone()
        if not row:
            return None
        return (row[0], int(row[1]), bool(row[2]), row[3])
    except Exception as exc:
        logger.error("Exception in claim_next_rebuild: %s", _safe_error(exc))
        return None


def requeue_orphan_rebuilds(*, unconditional: bool = False, exclude_ids: Iterable[str] = ()) -> int:
    """Put orphaned `running` rebuilds back to pending; returns how many.

    The same lease rule as requeue_orphans: only rows whose heartbeat is older than
    WORKER_LEASE_TIMEOUT_S (or missing) on PostgreSQL server time are touched,
    so a rebuild another worker is running stays with it.  A row claimed
    REBUILD_MAX_ATTEMPTS times is failed, not requeued.  Rows whose job no
    longer exists are deleted.  `exclude_ids` (the calling loop's
    running_rebuild_ids, #1227) are never touched, for the same reason as in
    requeue_orphans: a failed heartbeat during an outage must not put the
    loop's own running rebuild back to pending.
    """
    exclude = [str(j) for j in exclude_ids]
    not_in = f" AND job_id NOT IN ({','.join('?' * len(exclude))})" if exclude else ""
    try:
        conn = get_conn()
        if unconditional:
            where = "status='running'" + not_in
            params: tuple = tuple(exclude)
        else:
            where = (
                "status='running' AND "
                "(heartbeat_at IS NULL OR heartbeat_at::timestamptz < NOW() - make_interval(secs => ?))"
                + not_in
            )
            params = (LEASE_TIMEOUT_S, *exclude)
        with transaction(conn):
            # A rebuild of a deleted job has nothing to run for: the request goes with the job.
            conn.execute(
                "DELETE FROM rebuild_jobs WHERE status IN ('pending','running') "
                "AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = rebuild_jobs.job_id)"
            )
            quarantined = conn.execute(
                f"UPDATE rebuild_jobs SET status='failed', worker_id=NULL, heartbeat_at=NULL, result=? "
                f"WHERE {where} AND attempts >= ? RETURNING job_id, attempts",
                (f"quarantined after {REBUILD_MAX_ATTEMPTS} attempts (REBUILD_MAX_ATTEMPTS)",
                 *params, REBUILD_MAX_ATTEMPTS),
            ).fetchall()
            for row in quarantined:
                logger.warning(f"Rebuild of job {row[0]} quarantined after {row[1]} attempts (REBUILD_MAX_ATTEMPTS)")

        with transaction(conn):
            cur = conn.execute(
                f"UPDATE rebuild_jobs SET status='pending', worker_id=NULL, heartbeat_at=NULL, result=NULL "
                f"WHERE {where} AND attempts < ? RETURNING job_id",
                (*params, REBUILD_MAX_ATTEMPTS),
            )
            ids = [r[0] for r in cur.fetchall()]
            count = len(ids)
            if count > 0:
                notify_rebuild_queued(conn)
        if count > 0:
            logger.info(
                f"Requeued {count} orphaned rebuild(s) "
                f"({'unconditional' if unconditional else 'lease expired'})"
            )
        return count
    except Exception as exc:
        logger.error("Exception in requeue_orphan_rebuilds: %s", _safe_error(exc))
        return 0


def heartbeat_rebuilds(worker_id: str = WORKER_ID, *, only_job_ids: Iterable[str] | None = None) -> int:
    """Stamp `heartbeat_at` on the `running` rebuild rows this worker owns; returns how many.

    `only_job_ids` (the calling loop's `running_rebuild_ids`, #1230) restricts the stamp to the
    rebuilds this loop has a handle for: a `running` row whose handle is gone — a failed
    `thread.start()`, or one whose give-back UPDATE also failed — is then left to its lease, and
    `requeue_orphan_rebuilds` takes it back instead of the heartbeat refreshing it forever.
    """
    try:
        if only_job_ids is None:
            where = "status='running' AND worker_id=?"
            params: tuple = (worker_id,)
        else:
            ids = [str(j) for j in only_job_ids]
            if not ids:
                return 0
            where = f"status='running' AND worker_id=? AND job_id IN ({','.join('?' * len(ids))})"
            params = (worker_id, *ids)
        conn = get_conn()
        cur = conn.execute(
            f"UPDATE rebuild_jobs SET heartbeat_at={_PG_NOW_ISO} WHERE {where}",
            params,
        )
        return cur.rowcount
    except Exception as exc:
        logger.error("Exception in heartbeat_rebuilds: %s", _safe_error(exc))
        return 0


def _default_run_rebuild(job_id: str, quick: bool, mode: str | None) -> str | None:
    """The rebuild itself: api.worker.re_run_final_stages; resolved late so tests can replace it."""
    from api.worker import re_run_final_stages

    return re_run_final_stages(job_id, quick=quick, mode=mode)


def run_rebuild(job_id: str, requested_revision: int, quick: bool, mode: str | None, *,
                worker_id: str = WORKER_ID, runner=None) -> str:
    """Execute one claimed rebuild and settle its `rebuild_jobs` row (#1063).  Returns the row's `result`.

    Emits `bundle_building` before the build and `bundle_ready` after it (the data is the
    job's `review_revision` and `bundle_review_revision` as they stand), runs the
    rebuild — `re_run_final_stages`, whose conditional publication (ADR-0086) alone
    decides what is stored — and settles the row: `done` when the build ran, back to
    `pending` when a request that arrived during the build was not covered by it (a
    higher `requested_revision`, or another quick/mode; a successful build is
    re-queued whatever the claim count — coalescing is not a crash, #1271), `failed`
    on an error or, for a retry signal (refused/overtaken), past
    REBUILD_MAX_ATTEMPTS.  A job deleted meanwhile drops its row.
    """
    from api.worker import BundleInvalidError, FinalizeOvertaken, FinalizeRefused
    runner = runner or _default_run_rebuild
    with get_conn() as conn:
        job = conn.execute(
            "SELECT review_revision, bundle_review_revision FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
    if job is None:
        # The job is gone: the request goes with it, claim included.
        with _lock:
            with get_conn() as conn:
                conn.execute(
                    "DELETE FROM rebuild_jobs WHERE job_id=? AND status='running' AND worker_id=?",
                    (job_id, worker_id),
                )
                conn.commit()
        logger.info("[rebuild] job %s is gone: the rebuild request is dropped", one_line(job_id))
        return "job-deleted"
    emit_progress(job_id, EVENT_BUNDLE_BUILDING, {
        "review_revision": job["review_revision"],
        "bundle_review_revision": job["bundle_review_revision"],
    })
    result = "published"
    try:
        if runner(job_id, quick=quick, mode=mode) is None:
            result = "job-deleted"       # deleted while it was built: nothing was stored
    except BundleInvalidError:
        result = "invalid"               # stored with its verdict; not served (409 on GET /bundle)
    except FinalizeRefused:
        result = "refused"               # the worker took the job over meanwhile: retry on a later pass
    except FinalizeOvertaken:
        result = "overtaken"            # the review kept moving: rebuild again once it settles
    except Exception as exc:            # noqa: BLE001 — a failed rebuild never takes the loop down
        safe_exc = _safe_error(exc)
        logger.error("[rebuild] job %s: the rebuild failed: %s", one_line(job_id), safe_exc)
        result = f"error: {safe_exc}"
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                jrow = conn.execute(
                    "SELECT review_revision, bundle_review_revision FROM jobs WHERE id=?", (job_id,)
                ).fetchone()
                # FOR UPDATE: a finalize request arriving now blocks until this settle commits,
                # then its upsert sees the settled status (a 'done'/'failed' row goes back to 'pending').
                rrow = conn.execute(
                    "SELECT requested_revision, quick, mode, attempts FROM rebuild_jobs "
                    "WHERE job_id=? AND status='running' AND worker_id=? FOR UPDATE",
                    (job_id, worker_id),
                ).fetchone()
                if rrow is None:
                    # The claim was lost (requeued by another loop): the row is the new owner's to settle.
                    return result
                # A request that arrived while this build ran (a higher requested_revision, or
                # another quick/mode) is not covered by this build: put the row back to pending
                # so the loop runs it again.
                executed = (requested_revision, quick, mode)
                current = (int(rrow["requested_revision"]), bool(rrow["quick"]), rrow["mode"])
                changed = current != executed
                if result.startswith("error:"):
                    status, new_result = "failed", result
                elif changed and result == "published":
                    # (#1271) The build succeeded but a newer request is not covered by it:
                    # re-queue it cleanly, whatever the claim count.  Coalescing is not a
                    # crash — the REBUILD_MAX_ATTEMPTS bound below counts crash-lease
                    # retries only and must not settle a success as 'failed'/'published'.
                    status, new_result = "pending", None
                elif changed or result in ("refused", "overtaken"):
                    if rrow["attempts"] < REBUILD_MAX_ATTEMPTS:
                        status, new_result = "pending", None
                    else:
                        status, new_result = "failed", result
                else:
                    status, new_result = "done", result
                conn.execute(
                    "UPDATE rebuild_jobs SET status=?, result=?, "
                    "worker_id = CASE WHEN ? = 'pending' THEN NULL ELSE worker_id END, "
                    "heartbeat_at = CASE WHEN ? = 'pending' THEN NULL ELSE heartbeat_at END "
                    "WHERE job_id=? AND status='running' AND worker_id=?",
                    (status, new_result, status, status, job_id, worker_id),
                )
                if status == "pending":
                    notify_rebuild_queued(conn)
    if jrow is not None:
        emit_progress(job_id, EVENT_BUNDLE_READY, {
            "review_revision": jrow["review_revision"],
            "bundle_review_revision": jrow["bundle_review_revision"],
        })
    logger.info("[rebuild] job %s: rebuild %s (%s)", one_line(job_id), status, one_line(result))
    return result


def heartbeat(job_ids: Iterable[str], worker_id: str = WORKER_ID) -> int:
    """Stamp `heartbeat_at` on the `processing` rows this worker owns; returns how many."""
    ids = list(job_ids)
    if not ids:
        return 0
    try:
        conn = get_conn()
        placeholders = ",".join("?" * len(ids))
        cur = conn.execute(
            f"UPDATE jobs SET heartbeat_at={_PG_NOW_ISO} WHERE status='processing' AND worker_id=? "
            f"AND id IN ({placeholders})",
            (worker_id, *ids),
        )
        return cur.rowcount
    except Exception as exc:
        logger.error("Exception in heartbeat: %s", _safe_error(exc))
        return 0


def stamp_worker(worker_id: str, *, role: str, max_concurrent: int, started_at: str) -> bool:
    """Write this loop's row in worker_heartbeats, then delete the rows silent
    for WORKER_ROW_RETENTION_S.  Never raises: a failure is logged and returns
    False; the loop goes on claiming and running jobs, but stops touching its
    liveness file until a stamp succeeds again (WorkerLoop.run_once)."""
    try:
        conn = get_conn()
        conn.execute(
            "INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, heartbeat_at) "
            f"VALUES (?,?,?,?,?,{_PG_NOW_ISO}) "
            "ON CONFLICT (worker_id) DO UPDATE SET heartbeat_at = excluded.heartbeat_at",
            (worker_id, role, max_concurrent, __version__, started_at),
        )
        conn.execute(
            "DELETE FROM worker_heartbeats WHERE heartbeat_at::timestamptz < NOW() - make_interval(secs => ?)",
            (WORKER_ROW_RETENTION_S,),
        )
    except Exception as exc:
        logger.error("Exception in stamp_worker: %s", _safe_error(exc))
        return False
    try:
        # A diagnostic whose loop has no heartbeat row any more belongs to nobody (#1442).
        # On its own: this housekeeping says nothing of the worker's health.
        conn.execute("DELETE FROM worker_diagnostics WHERE worker_id NOT IN (SELECT worker_id FROM worker_heartbeats)")
    except Exception as exc:
        logger.error("Exception in stamp_worker (diagnostics): %s", _safe_error(exc))
    return True


def forget_worker(worker_id: str) -> None:
    """Delete a loop's worker_heartbeats row, and its published diagnostic, when it stops cleanly; never raises."""
    try:
        conn = get_conn()
        conn.execute("DELETE FROM worker_heartbeats WHERE worker_id=?", (worker_id,))
        conn.execute("DELETE FROM worker_diagnostics WHERE worker_id=?", (worker_id,))
    except Exception as exc:
        logger.error("Exception in forget_worker: %s", _safe_error(exc))


def publish_diagnostic(worker_id: str, result_json: str) -> bool:
    """Write this loop's LLM diagnostic (worker_diagnostics, #1442) with the server's clock;
    never raises: a failure is logged and returns False."""
    try:
        get_conn().execute(
            "INSERT INTO worker_diagnostics (worker_id, result_json, built_at) "
            f"VALUES (?,?,{_PG_NOW_ISO}) "
            "ON CONFLICT (worker_id) DO UPDATE SET result_json = excluded.result_json, built_at = excluded.built_at",
            (worker_id, result_json),
        )
        return True
    except Exception as exc:
        logger.error("Exception in publish_diagnostic: %s", _safe_error(exc))
        return False


def requested_diagnostic_at() -> str | None:
    """When the API last asked for a fresh diagnostic (diagnostic_requests, #1442), or None; never raises."""
    try:
        row = get_conn().execute("SELECT requested_at FROM diagnostic_requests WHERE id = 1").fetchone()
    except Exception as exc:
        logger.error("Exception in requested_diagnostic_at: %s", _safe_error(exc))
        return None
    return row["requested_at"] if row else None


def _default_spawn(job_id: str, file_path: str, original_filename: str, on_exit: Callable[[str], None]) -> Any:
    """Start the pipeline subprocess (api.worker._spawn_job); resolved late so tests can replace it."""
    from api.worker import _spawn_job

    return _spawn_job(job_id, file_path, original_filename, on_exit)


def touch_alive(path: Path | None = None) -> None:
    """Refresh the liveness file the container healthcheck watches; never raises.

    Opened with O_NOFOLLOW: on a host install /tmp is shared, and another user's
    symlink at that name must not make the worker create or touch its target.
    """
    target = path or ALIVE_FILE
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.utime(fd if os.utime in os.supports_fd else target)
        finally:
            os.close(fd)
    except OSError:
        pass


def _chosen() -> tuple[str, str] | None:
    """The provider and model of the active settings (#1450).  A database that does not answer gives None, the
    deployment's own: the diagnostic computed then cannot be published either."""
    from api.llm_choice import active_choice

    try:
        return active_choice(get_conn())
    except Exception as exc:
        logger.warning(f"[settings] the active revision cannot be read for the diagnostic ({type(exc).__name__})")
        return None


def _vision_chosen() -> tuple[str, str] | None:
    """The figures' provider and model of the active settings (#1452), read as _chosen reads the text's."""
    from api.llm_choice import active_vision

    try:
        return active_vision(get_conn())
    except Exception as exc:
        logger.warning(f"[settings] the active revision cannot be read for the diagnostic ({type(exc).__name__})")
        return None


class WorkerLoop:
    """Claims, spawns, heartbeats; keeps its worker_heartbeats row, busy or idle.

    Thread-safe: kick() is called from the request thread (role all), the poll
    thread and the watcher threads, and is serialised so a free slot is
    taken once.
    """

    def __init__(
        self,
        *,
        max_concurrent: int,
        worker_id: str = WORKER_ID,
        role: str = "worker",
        poll_s: float = POLL_S,
        heartbeat_s: float = HEARTBEAT_S,
        spawn: Callable[..., Any] | None = None,
    ) -> None:
        self.max_concurrent = max_concurrent
        self.worker_id = worker_id
        self.role = role                    # `worker`, or `all` for the API's own loop
        self.started_at = now_iso()
        self.poll_s = poll_s
        self.heartbeat_s = heartbeat_s
        self._handles: dict[str, Any] = {}
        # The rebuilds this loop runs now (threads, not subprocesses): job_id -> thread.
        self._rebuild_handles: dict[str, Any] = {}
        self._lock = threading.Lock()
        # Serialises kick(): the poll thread, a request thread (role all) and
        # the watcher threads all call it, and has_slot()+claim must be one step.
        self._kick_lock = threading.Lock()
        self._stop = threading.Event()
        # -inf, not 0.0: time.monotonic() counts from the boot, and a loop started
        # less than heartbeat_s after it must still stamp on its first pass.
        self._last_heartbeat = float("-inf")
        self._stamp_ok = True               # did the last stamp reach the database? (run_once)
        self._last_sweep = float("-inf")   # -inf for the same reason as _last_heartbeat (#1562)
        # -inf: the first stop_cancelled_if_due of a loop always reads the running jobs' statuses (#1150).
        self._last_stop_check = float("-inf")
        self._finished_since: dict[str, float] = {}       # job_id -> first stop pass that saw it finished (#1831)
        self._spawn = spawn
        # The rebuild runner; resolved at call time so tests can replace the module's run_rebuild.
        self._rebuild_runner = None
        # Dedicated autocommit LISTEN connection and self-pipe wakeup for run_forever (#1062).
        self._listen_conn: Any = None
        self._listen_url: str | None = None
        self._last_listen_url: str | None = None
        self._last_listen_attempt = float("-inf")
        self._last_listen_warn = float("-inf")
        self._wake_lock = threading.Lock()
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        # The LLM diagnostic (#1442): one computation thread at a time; the API's request
        # is read at most every DIAGNOSTIC_REQUEST_CHECK_S; the newest request answered.
        self._diag_thread: threading.Thread | None = None
        self._diag_last_mono = float("-inf")       # -inf: the first pass publishes
        self._diag_checked_mono = float("-inf")
        self._diag_seen_request: str | None = None
        self._diag_failed = False
        # The inference test (#1445): one thread at a time, the queue checked at most every INFERENCE_CHECK_S.
        self._inference_thread: threading.Thread | None = None
        self._inference_checked_mono = float("-inf")
        # The webhooks (#684): one thread at a time, the queue read at most every WEBHOOK_CHECK_S.
        self._webhook_thread: threading.Thread | None = None
        self._webhook_checked_mono = float("-inf")

    @property
    def running_ids(self) -> list[str]:
        """The ids of the jobs that this loop runs now."""
        with self._lock:
            return list(self._handles.keys())

    @property
    def running_rebuild_ids(self) -> list[str]:
        """The ids of the rebuilds that this loop runs now."""
        with self._lock:
            return list(self._rebuild_handles.keys())

    @property
    def running_count(self) -> int:
        """The number of jobs that this loop runs now."""
        with self._lock:
            return len(self._handles)

    def has_slot(self) -> bool:
        """True when the loop may start another job: there is no limit, or fewer jobs run than max_concurrent."""
        return self.max_concurrent <= 0 or self.running_count < self.max_concurrent

    def kick(self) -> int:
        """Start queued jobs while slots are free, one at a time, and return how many were started."""
        with self._kick_lock:
            return self._kick_locked()

    def _kick_locked(self) -> int:
        started = 0
        while self.has_slot() and not self._stop.is_set():
            claimed = claim_next_queued(self.worker_id)
            if claimed is None:
                break
            job_id, file_path, original_filename = claimed
            with self._lock:
                if job_id in self._handles:
                    # #1227: the row was requeued and reclaimed while this loop still
                    # runs it — never start a second subprocess on the same job; the
                    # handle already there is the one to keep.
                    already_running = True
                else:
                    already_running = False
                    self._handles[job_id] = None
            if already_running:
                logger.warning(f"Job {one_line(job_id)} is already running in this loop; not starting it twice")
                continue
            token = claimed_by.set(self.worker_id)
            try:
                handle = (self._spawn or _default_spawn)(job_id, file_path, original_filename, self._on_exit)
                with self._lock:
                    # Absent means the watcher already reported the exit (a
                    # subprocess can die before start() returns): keep it gone.
                    if job_id in self._handles:
                        self._handles[job_id] = handle
                started += 1
                logger.info(f"Started job {job_id}")
            except ClaimLost as exc:
                # Another loop holds the job now: its status is theirs to write, not this launch's to fail.
                with self._lock:
                    self._handles.pop(job_id, None)
                logger.warning(f"Launch abandoned for job {job_id}: {one_line(redact(str(exc)))}")
                continue
            except Exception as exc:
                with self._lock:
                    self._handles.pop(job_id, None)
                safe_exc = _safe_error(exc)
                _fail_job_if_still_processing(
                    job_id, f"could not start the pipeline process: {safe_exc}")
                logger.error("Failed to start job %s: %s", one_line(job_id), safe_exc)
                continue
            finally:
                claimed_by.reset(token)
        # Rebuilds (Stages 4+5, in this process) run in their own threads: much lighter
        # than a pipeline subprocess, so they do not take a job slot (#1063).  They have their
        # own cap, and no row is claimed without a place to run it: _rebuild_worker kicks again.
        while not self._stop.is_set() and len(self.running_rebuild_ids) < REBUILD_MAX_CONCURRENT:
            rebuild = claim_next_rebuild(self.worker_id)
            if rebuild is None:
                break
            job_id, requested_revision, quick, mode = rebuild
            with self._lock:
                if job_id in self._rebuild_handles:
                    # #1227: the row was requeued and reclaimed while this loop still
                    # runs it — the thread already there owns it; never start a second one.
                    logger.warning(f"Rebuild of job {one_line(job_id)} is already running in this loop; "
                                   "not starting it twice")
                    continue
                self._rebuild_handles[job_id] = None
            try:
                # #1230: the construction is inside the try too — a raise between the
                # claim and start() (constructor included) must take the same path,
                # or the `None` handle would stay forever and still count in
                # running_rebuild_ids, so the heartbeat would refresh the row forever.
                thread = threading.Thread(
                    target=self._rebuild_worker, args=(job_id, requested_revision, quick, mode),
                    name=f"rebuild-{job_id}", daemon=True,
                )
                with self._lock:
                    if job_id in self._rebuild_handles:
                        self._rebuild_handles[job_id] = thread
                thread.start()
            except Exception as exc:
                # #1230: a failed start must not leave the row `running` forever —
                # heartbeat_rebuilds would refresh it endlessly and the handle would
                # never be released.  Drop the handle and give the row back, still
                # conditioned on this claim's ownership; the next kick() reclaims it.
                with self._lock:
                    self._rebuild_handles.pop(job_id, None)
                safe_exc = _safe_error(exc)
                logger.error("Failed to start the rebuild thread of job %s: %s", one_line(job_id), safe_exc)
                try:
                    with _lock:
                        with get_conn() as conn:
                            with transaction(conn):
                                # No notify here (secrev-1230): the row keeps its
                                # created_at, so a NOTIFY would make every listening
                                # loop reclaim it at once and hot-loop
                                # claim/fail/give-back/notify while thread resources
                                # are exhausted. The next poll (WORKER_POLL_S) or
                                # the next completed rebuild's kick reclaims it.
                                conn.execute(
                                    "UPDATE rebuild_jobs SET status='pending', worker_id=NULL, heartbeat_at=NULL, "
                                    "result=? WHERE job_id=? AND status='running' AND worker_id=?",
                                    (f"could not start the rebuild thread: {safe_exc}", job_id, self.worker_id),
                                )
                except Exception as inner:
                    logger.error("Could not give the rebuild of job %s back after a failed thread start: %s",
                                 one_line(job_id), _safe_error(inner))
                break               # do not spin on the same row within this kick
            started += 1
            logger.info(f"Started rebuild of job {job_id}")
        return started

    def _rebuild_worker(self, job_id: str, requested_revision: int, quick: bool, mode: str | None) -> None:
        """Run one claimed rebuild in this thread, then free its slot and kick the loop."""
        try:
            (self._rebuild_runner or run_rebuild)(
                job_id, requested_revision, quick, mode, worker_id=self.worker_id)
        except Exception as exc:      # noqa: BLE001 — a rebuild never takes the loop down
            safe_exc = _safe_error(exc)
            logger.error("Exception in the rebuild of job %s: %s", one_line(job_id), safe_exc)
            try:
                with _lock:
                    with get_conn() as conn:
                        conn.execute(
                            "UPDATE rebuild_jobs SET status='failed', result=? "
                            "WHERE job_id=? AND status='running' AND worker_id=?",
                            (f"error: {safe_exc}", job_id, self.worker_id),
                        )
                        conn.commit()
            except Exception as inner:
                logger.error("Could not settle the failed rebuild of %s: %s", one_line(job_id), _safe_error(inner))
        finally:
            with self._lock:
                self._rebuild_handles.pop(job_id, None)
            if not self._stop.is_set():
                try:
                    self.kick()
                except Exception as exc:
                    logger.error(f"Exception in _rebuild_worker kick: {error_text(exc)}")

    def _on_exit(self, job_id: str) -> None:
        with self._lock:
            self._handles.pop(job_id, None)
        if not self._stop.is_set():
            try:
                self.kick()
            except Exception as exc:
                logger.error(f"Exception in _on_exit kick: {error_text(exc)}")

    def stamp(self) -> bool:
        """Write this loop's worker_heartbeats row (stamp_worker)."""
        return stamp_worker(self.worker_id, role=self.role, max_concurrent=self.max_concurrent,
                            started_at=self.started_at)

    def forget(self) -> None:
        """Delete this loop's worker_heartbeats row: it stopped cleanly."""
        forget_worker(self.worker_id)

    def heartbeat_if_due(self, now: float | None = None) -> bool:
        """Send the heartbeat for the jobs this loop runs when its period has passed or the last stamp failed. Return
        True when it sent one."""
        now = now or time.monotonic()
        # Retry on the next tick while the last stamp failed: a transient DB
        # error must not silence the liveness refresh for a whole period.
        if not self._stamp_ok or now - self._last_heartbeat >= self.heartbeat_s:
            heartbeat(self.running_ids, self.worker_id)
            # #1230: stamp only the rebuilds this loop has a handle for, so a `running`
            # row whose thread never started is left to its lease and requeued, not
            # refreshed forever.
            heartbeat_rebuilds(self.worker_id, only_job_ids=self.running_rebuild_ids)
            # A loop asked to stop writes no row: forget() may already have
            # deleted it (stop_embedded waits 5 s for the thread, then forgets).
            if not self._stop.is_set():
                self._stamp_ok = self.stamp()
            if self._stamp_ok or self._stop.is_set():
                self._last_heartbeat = now
            return True
        return False

    def diagnose_if_due(self, now: float | None = None) -> bool:
        """Start the LLM diagnostic on its own thread when it is due: on the first pass, every
        DIAGNOSTIC_PUBLISH_S, or once the API has asked for a fresh one (#1442).  Only role
        `worker` publishes, and never two computations at once; the claim and the heartbeat
        never wait for it.  Return True when it started one."""
        if self.role != "worker" or self._stop.is_set():
            return False
        now = now or time.monotonic()
        if self._diag_thread is not None and self._diag_thread.is_alive():
            return False
        if self._diag_failed and now - self._diag_last_mono < DIAGNOSTIC_RETRY_S:
            return False
        request = None
        if now - self._diag_checked_mono >= DIAGNOSTIC_REQUEST_CHECK_S:
            self._diag_checked_mono = now
            request = requested_diagnostic_at()
        asked = request is not None and (self._diag_seen_request is None or request > self._diag_seen_request)
        if not asked and now - self._diag_last_mono < DIAGNOSTIC_PUBLISH_S:
            return False
        self._diag_last_mono = now
        self._diag_failed = True                   # until the thread has published
        self._diag_thread = threading.Thread(target=self._publish_diagnostic, args=(request,),
                                             name="worker-diagnostic", daemon=True)
        self._diag_thread.start()
        return True

    def _publish_diagnostic(self, request: str | None) -> None:
        """The thread of diagnose_if_due: the diagnostic from this worker's own environment and
        probes, published under this loop's id.  Never raises: a failure is logged."""
        try:
            from pipeline.llm_diagnostic import diagnostic, encode_published
            from pipeline.stage3_llm import text_choice
            from pipeline.vlm import vision_choice

            # What a new analysis would use, for the text (#1450) and the figures (#1452).
            with text_choice(_chosen()), vision_choice(_vision_chosen()):
                result = encode_published(diagnostic(fresh=True))
            if self._stop.is_set():
                return                      # forget() ran meanwhile: no row for a stopped loop
            if publish_diagnostic(self.worker_id, result):
                self._diag_failed = False
                if request is not None:
                    self._diag_seen_request = request
        except Exception as exc:
            logger.error("Exception in worker diagnostic: %s", _safe_error(exc))

    def inference_test_if_due(self, now: float | None = None) -> bool:
        """Take the API's inference test when one is queued, and run it on its own thread (#1445): one at a time,
        never in the loop's thread, whatever the role.  Return True when it started one."""
        if self._stop.is_set():
            return False
        now = now or time.monotonic()
        if self._inference_thread is not None and self._inference_thread.is_alive():
            return False
        if now - self._inference_checked_mono < INFERENCE_CHECK_S:
            return False
        self._inference_checked_mono = now
        from api import inference_test

        request = inference_test.take(self.worker_id)
        if request is None:
            return False
        self._inference_thread = threading.Thread(target=inference_test.run, args=(request,),
                                                  name="worker-inference-test", daemon=True)
        self._inference_thread.start()
        return True

    def webhooks_if_due(self, now: float | None = None) -> bool:
        """Send the webhooks that are due, on a thread of their own (#684): a receiver that does not answer never
        holds the loop.  Return True when it started one."""
        if self._stop.is_set() or self._webhook_thread is not None and self._webhook_thread.is_alive():
            return False
        now = now or time.monotonic()
        if now - self._webhook_checked_mono < WEBHOOK_CHECK_S:
            return False
        self._webhook_checked_mono = now
        from api.webhooks import work_due
        if not work_due():               # no webhook: no thread, and no connection of its own
            return False
        self._webhook_thread = threading.Thread(target=self._send_webhooks, name="worker-webhooks", daemon=True)
        self._webhook_thread.start()
        return True

    def _send_webhooks(self) -> None:
        """The thread of webhooks_if_due.  Never raises: what is not sent stays in the database."""
        from api.webhooks import deliver_due
        try:
            deliver_due(self._stop)
        except Exception as exc:
            logger.error("Exception in webhook delivery: %s", _safe_error(exc))

    def stop_cancelled_if_due(self, now: float | None = None) -> int:
        """Stop the subprocesses of the jobs this loop runs that are no longer its to run; return how many.

        The safety net of the cancel (#1150): the subprocess's own hooks notice a cancel within
        their check period, but a process wedged before its first hook call, or running a stage
        that never checks, cannot hear one -- and neither can a job whose lease was reclaimed
        (an expired heartbeat requeued it, another loop may own it now), nor one whose report was
        deleted while it ran (tour 1, D1: DELETE accepts a cancelled job, and nothing may go on
        running for a report that no longer exists).  At most once per STOP_CHECK_S seconds:
        each pass reads the status of the jobs in `running_ids`.

        Such a subprocess is terminated, joined for at most STOP_JOIN_S seconds and killed if it
        survives.  Nothing is written -- the cancel route owns the terminal state, and a
        reclaimed job's status belongs to whoever holds it -- and the slot is freed here: the
        watcher's exit report frees it too, and both are idempotent.

        A run that finished by itself is left alone (#1831): it writes its status and releases its
        lease, then it still cleans up before it exits.  It has FINISH_GRACE_S seconds for that.  A run
        whose job another loop has ended looks the same and gets the same delay: it can write nothing."""
        now = now or time.monotonic()
        if now - self._last_stop_check < STOP_CHECK_S:
            return 0
        self._last_stop_check = now
        stopped = 0
        running = self.running_ids
        self._finished_since = {j: t for j, t in self._finished_since.items() if j in running}
        for job_id in running:
            try:
                with get_conn() as conn:
                    row = conn.execute("SELECT status, worker_id FROM jobs WHERE id=?", (job_id,)).fetchone()
            except Exception as exc:
                logger.error("Could not read the status of job %s: %s", one_line(job_id), _safe_error(exc))
                continue
            # A gone row stops the subprocess too (D1): the report was deleted, so whatever
            # the watcher would eventually report, this run is over as far as anyone cares.
            if row is not None and row["status"] != "cancelled" and row["worker_id"] == self.worker_id:
                continue                       # still ours and still running
            finished = (row is not None and row["worker_id"] is None
                        and row["status"] not in ("queued", "processing", "cancelled"))
            if finished and now - self._finished_since.setdefault(job_id, now) < FINISH_GRACE_S:
                continue                       # the job has its final status: let the run exit
            with self._lock:
                # A None handle is a spawn still in flight (_kick_locked): popping it here would drop the handle
                # the spawn is about to record, and the process would run uncounted. The next pass stops it (#1561).
                if job_id in self._handles and self._handles[job_id] is None:
                    continue
                handle = self._handles.pop(job_id, None)
            stopped += 1
            if row is None:
                reason = "deleted"
            elif row["status"] == "cancelled":
                reason = "cancelled"
            elif finished:
                reason = f"finished ({row['status']}) but still running after {FINISH_GRACE_S:g} s"
            else:
                reason = f"reclaimed ({row['status']})"
            logger.info(f"[cancel] stopping the subprocess of job {one_line(job_id)}: {reason}")
            if handle is not None:
                try:
                    handle.terminate()
                    handle.join(timeout=STOP_JOIN_S)
                    if handle.is_alive():
                        logger.warning(f"[cancel] job {one_line(job_id)} ignored SIGTERM; killing it")
                        handle.kill()
                except Exception as exc:
                    logger.error(f"[cancel] could not terminate the subprocess of {one_line(job_id)}: "
                                 f"{error_text(exc)}")
            self._on_exit(job_id)
        return stopped

    def sweep_if_due(self, now: float | None = None) -> int:
        """Run orphan export temp sweep and job-retention sweep at most once per RETENTION_SWEEP_S.

        When JOB_RETENTION_DAYS=0 (the default), aged orphan `.ctiparsor-export-*.tmp`
        files are still swept before `sweep_expired_jobs()` returns without touching the DB.
        """
        now = now or time.monotonic()
        if now - self._last_sweep < RETENTION_SWEEP_S:
            return 0
        self._last_sweep = now
        try:
            from api.export_tmp_sweep import sweep_orphan_export_temps

            sweep_orphan_export_temps()
        except Exception as exc:
            logger.error(f"[cleanup] orphan export temp sweep failed: {one_line(exc)}")
        from api.export_reconcile import settle_marked_exports

        settle_marked_exports()
        from api.routes.jobs import sweep_expired_jobs

        return sweep_expired_jobs()

    def run_once(self) -> int:
        # touch_alive() below is what the worker container's HEALTHCHECK
        # watches (a stale file after WORKER_POLL_S x ~60 means "wedged"). It
        # must not fire while the job store does not answer -- a bad
        # DATABASE_URL, a firewalled Postgres, a schema that was never
        # created -- or the container reports healthy forever while it can
        # never claim or process a job.  The calls below log their own
        # database errors and return (requeue_orphans, claim_next_queued,
        # heartbeat, stamp_worker), so the signal is the last stamp: while it
        # failed, no touch.  A stamp runs every heartbeat_s, so an outage turns
        # the container unhealthy a few minutes later, and the first good
        # stamp after it makes the touches resume.  An exception that reaches
        # this method skips the touch too.
        """One pass of the loop: requeue the orphaned jobs, start queued jobs while slots are free, and heartbeat. The
        alive file is touched only while the database answers. Return the number of jobs started."""
        db_ok = True
        try:
            # #1227: never requeue the jobs (or rebuilds) this loop runs itself.  During
            # a database outage their heartbeats failed, so their lease looks expired,
            # and requeueing them would let kick() reclaim them with the same worker_id
            # and start a second subprocess on the same job, overwriting the handle of
            # the first.  Their heartbeat is refreshed below, on this same pass.
            requeue_orphans(exclude_ids=self.running_ids)
            requeue_orphan_rebuilds(exclude_ids=self.running_rebuild_ids)
        except Exception as exc:
            logger.error("Exception in run_once requeue_orphans: %s", _safe_error(exc))
            db_ok = False
        n = 0
        try:
            n = self.kick()
        except Exception as exc:
            logger.error("Exception in run_once kick: %s", _safe_error(exc))
            db_ok = False
        try:
            self.heartbeat_if_due()
        except Exception as exc:
            logger.error("Exception in run_once heartbeat_if_due: %s", _safe_error(exc))
            db_ok = False
        try:
            # #1442: the LLM diagnostic runs on its own thread; this only starts it when it is due.
            self.diagnose_if_due()
        except Exception as exc:
            logger.error("Exception in run_once diagnose_if_due: %s", _safe_error(exc))
        try:
            # #1445: the API's inference test runs on its own thread; this only starts it when one is queued.
            self.inference_test_if_due()
        except Exception as exc:
            logger.error("Exception in run_once inference_test_if_due: %s", _safe_error(exc))
        try:
            # #684: the webhooks are sent on their own thread; this only starts it when it is time to look.
            self.webhooks_if_due()
        except Exception as exc:
            logger.error("Exception in run_once webhooks_if_due: %s", _safe_error(exc))
        try:
            # Housekeeping beside the heartbeat (#1150): throttled inside, so most passes
            # return at once; its own per-job errors are logged there.
            self.stop_cancelled_if_due()
        except Exception as exc:
            logger.error("Exception in run_once stop_cancelled_if_due: %s", _safe_error(exc))
        if not self._stamp_ok:
            db_ok = False
        # Housekeeping, not liveness: a sweep failure is logged (inside
        # sweep_expired_jobs/sweep_if_due) but must not mark the worker
        # unhealthy or skip touch_alive the way a claim/heartbeat failure does.
        try:
            self.sweep_if_due()
        except Exception as exc:
            logger.error("Exception in run_once sweep_if_due: %s", _safe_error(exc))
        if not db_ok:
            logger.warning("run_once: not touching the alive file -- a DB call failed (this pass, or the last stamp)")
            return n
        try:
            touch_alive()
        except Exception as exc:
            logger.error(f"Exception in run_once touch_alive: {error_text(exc)}")
        return n

    def _ensure_wake_pipe(self) -> tuple[int, int]:
        with self._wake_lock:
            if self._wake_r is None or self._wake_w is None:
                r_fd, w_fd = os.pipe()
                try:
                    os.set_blocking(r_fd, False)
                    os.set_blocking(w_fd, False)
                except Exception:
                    os.close(r_fd)
                    os.close(w_fd)
                    raise
                self._wake_r = r_fd
                self._wake_w = w_fd
            return self._wake_r, self._wake_w

    def _drain_wake_pipe(self) -> None:
        with self._wake_lock:
            r_fd = self._wake_r
            if r_fd is None:
                return
            while True:
                try:
                    data = os.read(r_fd, 1024)
                    if not data:
                        break
                except OSError:
                    break

    def _close_listen_conn(self) -> None:
        conn = self._listen_conn
        url = self._listen_url
        self._listen_conn = None
        self._listen_url = None
        if conn is not None:
            try:
                conn.close()
            except Exception as exc:
                logger.debug("closing listener connection failed: %s", _safe_error(exc, url=url))

    def _handle_listen_error(self, exc: Exception, *, url: str | None = None) -> None:
        active_url = url if url is not None else self._listen_url
        self._close_listen_conn()
        now = time.monotonic()
        interval = max(self.poll_s, 10.0)
        if now - self._last_listen_warn >= interval:
            self._last_listen_warn = now
            logger.warning(
                "LISTEN/NOTIFY connection unavailable (%s); falling back to %.1fs polling",
                _safe_error(exc, url=active_url),
                self.poll_s,
            )

    def _ensure_listen_conn(self) -> Any:
        import api.db as _db

        url = _db.DATABASE_URL
        conn = self._listen_conn
        if conn is not None:
            if (
                getattr(conn, "closed", False)
                or getattr(conn, "broken", False)
                or self._listen_url != url
            ):
                self._close_listen_conn()
            else:
                return conn
        now = time.monotonic()
        retry_interval = max(self.poll_s, 10.0)
        if url != self._last_listen_url:
            self._last_listen_attempt = float("-inf")
            self._last_listen_warn = float("-inf")
            self._last_listen_url = url
        if now - self._last_listen_attempt < retry_interval:
            return None
        self._last_listen_attempt = now
        try:
            import psycopg

            if url is None or backend_from_url(url) != "postgresql":
                return None
            conn = psycopg.connect(
                url,
                autocommit=True,
                connect_timeout=2,
                application_name="ctiparsor-listener",
            )
            self._listen_conn = conn
            self._listen_url = url
            conn.execute(f"LISTEN {JOB_NOTIFY_CHANNEL}")
            conn.execute(f"LISTEN {REBUILD_NOTIFY_CHANNEL}")
            return conn
        except Exception as exc:
            self._handle_listen_error(exc, url=url)
            return None

    def _wait_for_work(self) -> None:
        """Wait up to poll_s for a PostgreSQL NOTIFY, stop wakeup, or poll timeout."""
        if self._stop.is_set():
            return
        deadline = time.monotonic() + self.poll_s
        empty_wakeups = 0
        while not self._stop.is_set():
            remaining = deadline - time.monotonic()
            if not (remaining > 0):
                return
            listen_conn = self._ensure_listen_conn()
            if listen_conn is None:
                self._stop.wait(remaining)
                return
            try:
                if list(listen_conn.notifies(timeout=0)):
                    return
                listen_fd = listen_conn.fileno()
                wake_r, _ = self._ensure_wake_pipe()
                if self._stop.is_set():
                    return
                t_wait = time.monotonic()
                with selectors.DefaultSelector() as selector:
                    selector.register(listen_fd, selectors.EVENT_READ, data="listen")
                    selector.register(wake_r, selectors.EVENT_READ, data="wake")
                    events = selector.select(timeout=remaining)
                if not events:
                    return
                ready = {key.data for key, _ in events}
                if "wake" in ready:
                    self._drain_wake_pipe()
                    return
                if "listen" in ready:
                    notifs = list(listen_conn.notifies(timeout=0))
                    if notifs:
                        return
                    if getattr(listen_conn, "closed", False) or getattr(listen_conn, "broken", False):
                        raise RuntimeError("listen connection closed")
                    if time.monotonic() - t_wait < 0.005:
                        empty_wakeups += 1
                        if empty_wakeups >= 8:
                            raise RuntimeError("listen connection readable with no notifications")
                    else:
                        empty_wakeups = 0
            except Exception as exc:
                self._handle_listen_error(exc)
                remaining = deadline - time.monotonic()
                if remaining > 0 and not self._stop.is_set():
                    self._stop.wait(remaining)
                return

    def close(self) -> None:
        """Close the listener connection and wakeup pipe (idempotent)."""
        self._close_listen_conn()
        with self._wake_lock:
            for attr in ("_wake_r", "_wake_w"):
                fd = getattr(self, attr, None)
                if fd is not None:
                    setattr(self, attr, None)
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()

    def run_forever(self) -> None:
        """Run run_once until stop() is called, waking immediately on NOTIFY or poll_s fallback."""
        try:
            if self._stop.is_set():
                return
            self._ensure_wake_pipe()
            self._ensure_listen_conn()
            while not self._stop.is_set():
                self.run_once()
                if not self._stop.is_set():
                    self._wait_for_work()
        finally:
            self.close()

    def stop(self) -> None:
        """Ask run_forever to return immediately or after its current pass."""
        self._stop.set()
        with self._wake_lock:
            w_fd = self._wake_w
            if w_fd is not None:
                try:
                    os.write(w_fd, b"\x00")
                except OSError:
                    pass

    def drain(self, timeout_s: float) -> list[str]:
        """Wait up to timeout_s seconds for the running jobs to finish, and return the ids that are still running."""
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                if not self._handles:
                    return []
            time.sleep(0.5)
        with self._lock:
            return list(self._handles.keys())

    def terminate_and_requeue(self, job_ids: Iterable[str], *, deadline: float | None = None) -> int:
        """Requeue the given jobs of this loop without counting the attempt, then terminate their processes. Return the
        number of jobs requeued.  `deadline` (a time.monotonic() value) bounds the wait for each process to end: past
        it, every job is still requeued and terminated, but each join returns at once (#747)."""
        count = 0
        for job_id in job_ids:
            with self._lock:
                handle = self._handles.pop(job_id, None)
            # Requeue FIRST, conditioned on the current lease owner.  Clearing
            # worker_id before the SIGTERM neutralizes the subprocess watcher's
            # _finalize_job(jid, "failed", owner_worker_id), which would
            # otherwise freeze the job as failed the instant the signal lands.
            # A job already taken over by another worker (worker_id no longer
            # ours) is left untouched.
            try:
                conn = get_conn()
                with transaction(conn):
                    cur = conn.execute(
                        # A clean stop is not a failure of the job: the attempt its claim counted is given back
                        # (ADR-0097 item 20). Only a lost lease (requeue_orphans) keeps the attempt.
                        f"UPDATE jobs SET status='queued', worker_id=NULL, heartbeat_at=NULL, "
                        f"updated_at={_PG_NOW_ISO}, "
                        "attempts = GREATEST(attempts - 1, 0) WHERE id=? AND status='processing' AND worker_id=?",
                        (job_id, self.worker_id),
                    )
                    if cur.rowcount > 0:
                        count += 1
                        notify_job_queued(conn)
            except Exception as exc:
                logger.error("Failed to requeue %s: %s", one_line(job_id), _safe_error(exc))
            if handle is not None:
                try:
                    handle.terminate()
                    wait = 5 if deadline is None else max(0.0, min(5.0, deadline - time.monotonic()))
                    handle.join(timeout=wait)
                except Exception as exc:
                    logger.error(f"Failed to terminate handle for {job_id}: {error_text(exc)}")
        if count > 0:
            logger.info(f"Terminated and requeued {count} job(s)")
        return count


_embedded: WorkerLoop | None = None
_embedded_thread: threading.Thread | None = None
# The whole of stop_embedded: the loop's join, the wait for a claim in flight, and the
# joins of the job processes (#747).
_STOP_BUDGET_S = 15.0
_embedded_lock = threading.Lock()


def start_embedded(*, max_concurrent: int | None = None) -> WorkerLoop:
    """Start (once) the in-process loop of role `all` on a daemon thread and return it."""
    global _embedded, _embedded_thread
    with _embedded_lock:
        if _embedded is not None:
            return _embedded
        if max_concurrent is None:
            from api.worker import _MAX_CONCURRENT_JOBS

            max_concurrent = _MAX_CONCURRENT_JOBS
        _embedded = WorkerLoop(max_concurrent=max_concurrent, role="all")
        _embedded_thread = threading.Thread(target=_embedded.run_forever, name="queue-loop", daemon=True)
        _embedded_thread.start()
        return _embedded


def embedded() -> WorkerLoop | None:
    """The loop that start_embedded started in this process, or None when none was started."""
    return _embedded


def stop_embedded(timeout_s: float = 5.0) -> None:
    """Stop the in-process loop, delete its worker_heartbeats row and forget it
    (a no-op when none was started).  The whole stop takes at most _STOP_BUDGET_S seconds."""
    global _embedded, _embedded_thread
    deadline = time.monotonic() + _STOP_BUDGET_S
    with _embedded_lock:
        if _embedded is not None:
            _embedded.stop()
        if _embedded_thread is not None:
            _embedded_thread.join(timeout=timeout_s)
        if _embedded is not None:
            # stop() makes the loop start no job from now on, but a claim already under way may still be
            # spawning one, and the loop thread may outlive the join.  Waiting for the kick lock lets that
            # claim finish, so its job is in running_ids; a kick after this point starts nothing.
            settled = _embedded._kick_lock.acquire(timeout=max(0.0, deadline - time.monotonic()))
            if not settled:
                logger.warning("stop_embedded: a job claim is still in flight; requeueing without waiting for it")
            try:
                running = _embedded.running_ids
            finally:
                if settled:
                    _embedded._kick_lock.release()
            # Requeue the jobs still running before forgetting the loop: their daemon children die with this
            # process, and their watchers would otherwise mark the jobs failed (#747).
            _embedded.terminate_and_requeue(running, deadline=deadline)
            _embedded.forget()
            if not _embedded_thread or not _embedded_thread.is_alive():
                _embedded.close()
        _embedded = None
        _embedded_thread = None


def main(argv: list[str] | None = None) -> int:
    """Entry point of a worker process (`python -m api.queue_loop`).

    Runs the loop until SIGTERM/SIGINT, then gives running reports
    WORKER_DRAIN_S to finish, requeues the rest and deletes its
    worker_heartbeats row.  `--once` runs a single pass and exits, for
    diagnostics and tests; it deletes its row too.
    """
    setup_logging()
    # A bad STIX_TLP stops the worker here, not at its first bundle (ADR-0073).
    from pipeline.stage4_stix_mapping import tlp_default
    logger.info("[queue] default TLP: %s", tlp_default())
    # Likewise a bad ATTACK_RELEASE (ADR-0087), which this call fixes for the process.
    from pipeline import attack_data
    logger.info("[queue] ATT&CK release: %s", attack_data.current().version)
    # #982 — a missing optional dependency (OCR, iocextract, a spaCy model) is
    # said once here, and each run's stage report marks the stage degraded.
    from api.worker import log_missing_optional_dependencies
    log_missing_optional_dependencies()
    parser = argparse.ArgumentParser(description="Job-queue supervisor (role worker)")
    from api.worker import _MAX_CONCURRENT_JOBS

    parser.add_argument("--max-concurrent", type=int, default=_MAX_CONCURRENT_JOBS)
    parser.add_argument("--once", action="store_true", help="Run a single pass and exit")
    args = parser.parse_args(argv)

    # Bring the schema to this code's version before taking any job (ADR-0077).
    # Under the migration lock: whichever of the API and the workers starts
    # first migrates, the others wait and find nothing left to do.
    from api.db import init_db
    init_db()
    # The files of deleted jobs that a previous run could not remove (#724).
    from api.routes.jobs import retry_pending_cleanups
    retry_pending_cleanups()
    # Orphan `.ctiparsor-export-*.tmp` files left by a killed finalize (#1089).
    try:
        from api.export_tmp_sweep import sweep_orphan_export_temps
        sweep_orphan_export_temps()
    except Exception as exc:
        logger.error(f"[cleanup] orphan export temp sweep failed: {one_line(exc)}")
    # Exports whose publication stopped between the rename and the commit (#1508).
    from api.export_reconcile import settle_marked_exports
    settle_marked_exports()

    logger.info(
        f"[queue] worker {WORKER_ID} starting: max_concurrent={args.max_concurrent}, "
        f"poll={POLL_S}s, heartbeat={HEARTBEAT_S}s, lease={LEASE_TIMEOUT_S}s"
    )
    # A warning only: the concurrency stays the operator's (ADR-0037).
    warn_if_memory_short(args.max_concurrent)

    loop = WorkerLoop(max_concurrent=args.max_concurrent)

    if args.once:
        loop.run_once()
        loop.forget()
        return 0

    def _signal_handler(signum: int, frame: Any) -> None:
        logger.info("[queue] stop requested")
        loop.stop()

    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    try:
        loop.run_forever()

        still = loop.drain(DRAIN_S)
        if still:
            loop.terminate_and_requeue(still)
            logger.warning(f"Drain timeout: {len(still)} job(s) still running, requeued")
    finally:
        loop.forget()
        loop.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
