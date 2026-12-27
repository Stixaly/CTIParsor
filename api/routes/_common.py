"""Guards and small workflows shared by the job-scoped route modules."""
from __future__ import annotations

import functools
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from fastapi import HTTPException
from psycopg import Error as PostgresError
from psycopg.errors import DeadlockDetected

from api.admin_settings import freeze_for_job
from api.baseline_store import intake_json, log_exclusions, scrubbed
from api.db import (
    EVENT_DONE,
    EVENT_QUEUED,
    _insert_progress_event,
    _lock,
    get_conn,
    now_iso,
    reset_connections,
    transaction,
)
from api.db_backend import DBConnection
from api.logging_config import error_text, get_logger
from api.response_models.upload import DuplicateDetail, DuplicateImportResponse, DuplicateReport, ImportSettings
from pipeline import baseline_stix
from pipeline import report_source as report_source_module
from pipeline.baseline_stix import MAX_BASELINE_BYTES, BaselineError, BaselineIndex, Intake
from pipeline.env_flags import env_bool
from pipeline.extraction_scope import PRESETS, offered_types, parse_types
from pipeline.report_source import SourceInfo
from pipeline.stage4_stix_mapping import TLP_LEVELS, tlp_default

logger = get_logger(__name__)


def storable_text(v: str | None) -> str | None:
    """`v`, or a ValueError if PostgreSQL TEXT cannot hold it, for a pydantic
    `field_validator`: a NUL byte or a lone UTF-16 surrogate would otherwise
    fail at the INSERT as a psycopg.DataError, so a 500 (#495, #525)."""
    if v is None:
        return v
    if "\x00" in v:
        raise ValueError("NUL byte is not allowed")
    try:
        v.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("lone UTF-16 surrogate is not allowed") from exc
    return v


def if_none_match_matches(if_none_match: str | None, etag: str) -> bool:
    """Whether an If-None-Match header names `etag`, or is `*`.

    Split on commas and strip whitespace, compare strings only — no regex.  A
    `W/` prefix is stripped for the comparison (a weak validator names the same
    entity as its strong form), but only an exact `*` token is the wildcard:
    `W/*` is not one (RFC 9110 — `*` is not an entity-tag), so it names nothing.
    A missing or empty header names nothing."""
    tags = [t.strip() for t in (if_none_match or "").split(",")]
    return "*" in tags or any(t.removeprefix("W/") == etag for t in tags)


def refuse_nul_id(job_id: str) -> None:
    """Raise 404 for an id holding a NUL (`%00` in the URL), before the database sees it.

    PostgreSQL refuses a NUL in a text parameter (a DataError, so a 500), and no
    job has one: the answer is the one an unknown id gets (issue #386).
    """
    if "\x00" in job_id:
        raise HTTPException(404, "Job not found")


def require_job(conn: DBConnection, job_id: str) -> None:
    """Raise 404 unless *job_id* names an existing job.

    Ten handlers across four route modules repeated this guard verbatim.  It
    takes the caller's already-open connection rather than opening its own — as
    a FastAPI dependency it would have added a second connection per request,
    which is exactly the kind of extra SQLite traffic this codebase has had to
    hunt down before.
    """
    refuse_nul_id(job_id)
    if not conn.execute("SELECT id FROM jobs WHERE id=?", (job_id,)).fetchone():
        raise HTTPException(404, "Job not found")


_DEADLOCK_ATTEMPTS = 3


def retry_on_deadlock(handler):
    """Run a write handler again when PostgreSQL cancels its transaction to end a deadlock (#1040).

    A DELETE of the job by another process holds the job's row (migration 12's trigger) while a
    write to the job's review holds rows the DELETE needs: PostgreSQL cancels one of the two.
    The cancelled transaction wrote nothing, so the handler runs again from its first check: it
    answers 404 once the job is gone, or does its work if the deletion was undone.  Use it only
    on a handler whose writes are all in one transaction.  503 after the last attempt."""
    @functools.wraps(handler)
    def _run(*args, **kwargs):
        for attempt in range(1, _DEADLOCK_ATTEMPTS + 1):
            try:
                return handler(*args, **kwargs)
            except DeadlockDetected:
                logger.warning(f"[review] {handler.__name__}: deadlock, attempt {attempt}/{_DEADLOCK_ATTEMPTS}")
        raise HTTPException(503, "The report is being changed by another request. Retry.")

    return _run


def renew_retention(conn: DBConnection, job_id: str) -> None:
    """Record that an analyst decided or edited this report now (#723).

    The retention sweep counts this time (`jobs.activity_at`, migration 21), so a report
    an analyst is working on is not deleted as idle.  Call it inside the transaction of
    the write it records: a rollback takes the renewal back too.  GET and polling never
    call it.
    """
    conn.execute("UPDATE jobs SET activity_at=? WHERE id=?", (now_iso(), job_id))


# ── A baseline STIX bundle (ADR-0090) ───────────────────────────────────────

# What a route that reads a baseline can answer besides its own codes.
BASELINE_REFUSED: dict[int | str, dict[str, Any]] = {
    400: {"description": "STIX enrichment is off, or the baseline cannot be used (not UTF-8, not JSON, not a STIX "
                         "2.1 bundle, several reports and no `baseline_report_id`, a report it does not hold), or "
                         "the job's TLP or PAP is lower than the baseline's; `detail` says why."},
    413: {"description": "The baseline is larger than `max_bytes` (GET /api/baselines/status)."},
    503: {"description": "Busy reading other STIX bundles (retry), or the processing queue is full."},
}

IMPORT_RESPONSES = {
    **BASELINE_REFUSED,
    409: {"model": DuplicateImportResponse,
          "description": "Identical source content exists and on_duplicate is ask. No job was created."},
    503: {"description": "Busy reading other STIX bundles, the processing queue is full, or the job store "
                         "could not check or accept the import. Retry later."},
}
# At most this many baselines are read at once in this process, whichever route
# they come by: a read is CPU and memory (a 20 MB bundle parses to hundreds of
# MB), and the four rate limits that guard these routes are independent.
_INTAKE_SLOTS = threading.BoundedSemaphore(2)
_INTAKE_WAIT_S = 30.0


# On unless STIX_ENRICHMENT_ENABLED=false (ADR-0090 accepted).  Read at each
# request, not at import: a test (or an operator, after a restart) turns the mode
# off without reloading the module.
def enrichment_enabled() -> bool:
    """True unless STIX_ENRICHMENT_ENABLED turns enrichment off. It is on by default."""
    return env_bool("STIX_ENRICHMENT_ENABLED", default=True)


def require_enrichment() -> None:
    """Answer 400 when STIX enrichment is off on this server."""
    if not enrichment_enabled():
        raise HTTPException(400, "STIX enrichment is not enabled on this server")


def check_baseline_request(present: bool, report_id: str | None) -> None:
    """The cheap refusals, before a byte of the baseline is read: the mode is off,
    or a `baseline_report_id` comes with no baseline."""
    if present:
        require_enrichment()
    elif report_id and report_id.strip():
        raise HTTPException(400, "baseline_report_id needs a baseline")


@contextmanager
def intake_slot() -> Iterator[None]:
    """Hold one of the process's reading slots; 503 after `_INTAKE_WAIT_S` without one."""
    if not _INTAKE_SLOTS.acquire(timeout=_INTAKE_WAIT_S):
        raise HTTPException(503, "Busy reading another STIX bundle, retry in a moment.")
    try:
        yield
    finally:
        _INTAKE_SLOTS.release()


def part_has_content(file: BinaryIO) -> bool:
    """Does an uploaded part start with something other than whitespace?  Looks at its
    first bytes only and puts the file back: it serves the refusals that must not read
    the whole baseline."""
    head = file.read(4096)
    file.seek(0)
    return bool(head.strip())


def read_baseline_file(file: BinaryIO) -> bytes:
    """The bytes of an uploaded baseline; one byte past the limit is enough to refuse."""
    return file.read(MAX_BASELINE_BYTES + 1)


def baseline_text_bytes(text: str) -> bytes:
    """The bytes of a baseline sent as text (`baseline_bundle`)."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:         # a lone surrogate: the text is no file's content
        raise HTTPException(400, "The baseline is not valid UTF-8.") from exc


def check_baseline_bytes(raw: bytes) -> None:
    """413 past the size limit, 400 unless UTF-8 (json.loads would also read UTF-16
    and UTF-32; the table holds UTF-8)."""
    if len(raw) > MAX_BASELINE_BYTES:
        raise HTTPException(
            413, f"Baseline too large. Maximum allowed size is {MAX_BASELINE_BYTES // (1024 * 1024)} MB.")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(400, "The baseline is not valid UTF-8.") from exc


@dataclass(frozen=True)
class StoredBaseline:
    raw: bytes
    index: BaselineIndex
    intake: Intake


def read_baseline(raw: bytes | None, report_id: str | None) -> StoredBaseline | None:
    """The baseline of an ingestion request, or None when it carries none (nothing
    sent, or only whitespace).

    HTTPException 400 when the feature is off, when the bytes cannot be used
    (not UTF-8, not a STIX 2.1 bundle, several reports and no `report_id`, a
    `report_id` the bundle does not hold, a `report_id` with no bundle), 413
    when they are too large and 503 when other reads hold every slot.  Reads the
    stix2 parse only: the JSON schemas run in the worker, so a request does not
    wait seconds for them.
    """
    if raw is not None and len(raw) <= MAX_BASELINE_BYTES and not raw.strip():
        raw = None
    report_id = (report_id or "").strip() or None
    check_baseline_request(raw is not None, report_id)
    if raw is None:
        return None
    check_baseline_bytes(raw)
    try:
        with intake_slot():
            index, intake, _ = baseline_stix.intake(raw, report_id=report_id, preview=False, validate=False)
    except BaselineError as exc:
        raise HTTPException(400, str(exc)) from exc
    if index is None:              # only a preview returns no index
        raise HTTPException(400, "The baseline needs a report to be chosen.")
    return StoredBaseline(raw, index, scrubbed(intake))


def tlp_at_least(level: str, minimum: str) -> bool:
    """Is TLP `level` as restrictive as `minimum`?  Both in `normalise_tlp`'s vocabulary."""
    return TLP_LEVELS.index(level) >= TLP_LEVELS.index(minimum)


def pap_at_least(level: str, minimum: str) -> bool:
    """Is PAP `level` as restrictive as `minimum`?  Both in `_pap_marking`'s vocabulary
    (WHITE, GREEN, AMBER, RED); the order is the baseline module's, which has no public name for it."""
    return baseline_stix._PAP_ORDER.index(level) >= baseline_stix._PAP_ORDER.index(minimum)


def baseline_markings(baseline: StoredBaseline | None, tlp: str | None,
                      pap: str | None) -> tuple[str | None, str | None]:
    """The job's TLP and PAP once the baseline's minimum is applied (D2): a lower
    level is refused with 400.  With no TLP the job gets the more restrictive of the
    minimum and the server's default (STIX_TLP), so a baseline never makes a job less
    restricted than the full mode would; PAP has no default, so it takes the minimum.
    The routes call it before they store or capture anything; `start_job` calls it
    again."""
    if baseline is None:
        return tlp, pap
    intake = baseline.intake
    if intake.min_tlp is not None:
        if tlp is None:
            default = tlp_default()
            tlp = default if tlp_at_least(default, intake.min_tlp) else intake.min_tlp
        elif not tlp_at_least(tlp, intake.min_tlp):
            raise HTTPException(400, f"tlp_level {tlp} is lower than the TLP:{intake.min_tlp} the baseline carries.")
    if intake.min_pap is not None:
        if pap is None:
            pap = intake.min_pap
        elif not pap_at_least(pap, intake.min_pap):
            raise HTTPException(400, f"pap_level {pap} is lower than the PAP:{intake.min_pap} the baseline carries.")
    return tlp, pap


def resolve_extraction_scope(preset: str | None, types: list[str] | None) -> dict | None:
    """The scope a job is stored with (ADR-0117): None for every type, else
    `{"preset": ..., "types": [sorted STIX types]}`.  400, naming the problem, for a
    preset that does not exist, an empty or unknown or not offered type, and a preset
    and types that disagree.  The "everything" preset and a set covering every type
    offered are None: a job without a scope runs as it always did.  `custom` is no
    preset a client sends: a custom choice is `types` alone."""
    # An empty form field is no choice: a multipart `extraction_types=` arrives as [""].
    preset = preset or None
    if types is not None and types and not any(types):
        types = None
    if preset is None and types is None:
        return None
    if preset is not None and preset not in PRESETS:
        raise HTTPException(400, f"Invalid extraction_preset '{preset}'. Valid: {', '.join(PRESETS)}")
    offered = offered_types()
    chosen: frozenset[str] | None
    if types is None:
        chosen = PRESETS[preset or "everything"]
    else:
        try:
            chosen = parse_types(types) or frozenset()
        except ValueError as exc:
            raise HTTPException(400, f"Invalid extraction_types: {exc}") from exc
        missing = sorted(chosen - set(offered))
        if missing:
            raise HTTPException(400, f"Invalid extraction_types: not offered on this installation: "
                                     f"{', '.join(missing)}")
        if preset == "everything" and set(offered) <= chosen:
            return None
        if preset is not None and chosen != PRESETS[preset]:
            raise HTTPException(400, f"extraction_types and extraction_preset '{preset}' disagree")
    if chosen is None or set(offered) <= chosen:
        return None
    name = preset or next((n for n, t in PRESETS.items() if t == chosen), "custom")
    return {"preset": name, "types": sorted(chosen)}


def stored_extraction_scope(raw: str | None) -> dict | None:
    """The scope `start_job` stored for a job: None for every type.  ValueError for a
    value that is not one `resolve_extraction_scope` returns, so that no reader of it
    ever takes a broken scope for every type: the worker and Finalize fail, the
    listings serve null."""
    if raw is None:
        return None
    scope = json.loads(raw)
    if (not isinstance(scope, dict) or not isinstance(scope.get("preset"), str)
            or not isinstance(scope.get("types"), list) or not scope["types"]
            or not all(isinstance(t, str) for t in scope["types"])):
        raise ValueError(f"malformed extraction scope stored for the job: {raw[:200]!r}")
    return {"preset": scope["preset"], "types": scope["types"]}


def _check_duplicate(conn: DBConnection, source_sha256: str, requested: ImportSettings) -> None:
    # PostgreSQL releases this lock with the transaction, including on refusal.
    # Only the lock key is truncated: the lookup uses the entire fingerprint.
    # At READ COMMITTED, the separate SELECT sees the previous holder's commit.
    key = int.from_bytes(bytes.fromhex(source_sha256[:16]), signed=True)
    conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
    conn.execute("SET LOCAL lock_timeout = '2s'")
    # The session's own statement_timeout is read first, so the lookup can give it back: the INSERT that follows
    # in this transaction (the job, then its baseline of up to MAX_BASELINE_BYTES) keeps the session's limit.
    session_timeout = conn.execute("SELECT current_setting('statement_timeout')").fetchone()[0]
    conn.execute("SET LOCAL statement_timeout = '5s'")
    conn.execute("SELECT pg_advisory_xact_lock(?::bigint)", (key,))
    # A job still "uploaded" is no duplicate: no worker takes that status, so it never runs (its start failed, or it
    # is a rerun child whose start raised). The listing and the total both leave it out. Accepted trade-off: a
    # `create` import is "uploaded" from its insert until it is queued, so an `ask` in that instant does not see it.
    rows = conn.execute(
        "SELECT id, original_filename, created_at, status, tlp_level, pap_level, pipeline_mode, "
        "extraction_scope_json, (SELECT count(*) FROM jobs WHERE source_sha256=? AND status <> 'uploaded') AS total "
        "FROM jobs WHERE source_sha256=? AND status <> 'uploaded' ORDER BY created_at DESC, id DESC LIMIT 5",
        (source_sha256, source_sha256),
    ).fetchall()
    conn.execute("SELECT set_config('statement_timeout', ?, true)", (session_timeout,))
    if not rows:
        return
    reports = [
        DuplicateReport(
            id=row["id"], filename=row["original_filename"], created_at=row["created_at"],
            status=row["status"], tlp_level=row["tlp_level"], pap_level=row["pap_level"],
            pipeline_mode=row["pipeline_mode"],
            extraction_scope=stored_extraction_scope(row["extraction_scope_json"]),
        )
        for row in rows
    ]
    detail = DuplicateDetail(total=rows[0]["total"], reports=reports, requested=requested)
    raise HTTPException(409, detail.model_dump())


def _checked_queue_position(conn: DBConnection, job_id: str) -> int:
    """The place in the queue of a checked import whose rows this transaction just wrote.  503 when the queue is
    full: the caller's transaction then rolls those rows back.  Called last, because every checked import takes
    this one lock: held across a slow insert, it would refuse the others."""
    from api.worker import _QUEUE_MAX_DEPTH

    # Independently keyed from the source lock (two-int advisory key space).
    conn.execute("SELECT pg_advisory_xact_lock(682, 1)")
    position = conn.execute(
        "SELECT count(*) FROM jobs WHERE status='queued' AND id <> ?", (job_id,)).fetchone()[0] + 1
    if 0 < _QUEUE_MAX_DEPTH < position:
        raise HTTPException(503, "The processing queue is full — try again in a few minutes.")
    return position


def _kick_checked_import(job_id: str) -> str:
    """The job is already durable: a failed kick must never discard its source."""
    from api import queue_loop

    if queue_loop.role() == "all":
        try:
            queue_loop.start_embedded().kick()
            row = get_conn().execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
            if row and row["status"] == "processing":
                return "processing"
        except Exception as exc:
            logger.error("Could not start queued import %s immediately: %s", job_id, error_text(exc))
    return "queued"


def _fail_unqueued_job(job_id: str) -> str | None:
    """Mark a job that never reached the queue as failed, with its `done` event.
    Returns the job's status afterwards: "failed" when it was still "uploaded",
    the status it already had otherwise ("queued": its upload must stay), None
    when the database cannot be read (the retention sweep removes the row later)."""
    try:
        with _lock:
            with get_conn() as conn:
                with transaction(conn):
                    cur = conn.execute(
                        "UPDATE jobs SET status='failed', source_sha256=NULL, updated_at=? "
                        "WHERE id=? AND status='uploaded'",
                        (now_iso(), job_id))
                    if cur.rowcount == 1:
                        _insert_progress_event(conn, job_id, EVENT_DONE, {
                            "status": "failed", "error": "The job could not be queued — try again."})
                        # As for a job the full queue rejects: one that never runs keeps no baseline.
                        conn.execute("DELETE FROM job_baselines WHERE job_id=?", (job_id,))
                        return "failed"
                    row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
                    return row[0] if row else None
    except Exception as exc:  # noqa: BLE001 — the caller answers either way
        logger.error(f"[jobs] could not mark unqueued job {job_id} failed: "
                     f"{error_text(exc)}")
        return None


_IMPORT_NOT_STORED = "The report import could not be checked or stored — try again later."


class ImportOutcomeUnknown(HTTPException):
    """A 503 whose job may exist: its COMMIT may have been applied, and its answer and the store were lost. The
    routes keep the request's source files, so the job's file is not removed (its id is in the log)."""

    def __init__(self) -> None:
        super().__init__(503, _IMPORT_NOT_STORED)


def _stored_after_lost_answer(job_id: str) -> bool | None:
    """Whether the job's row is in the store, after its COMMIT's answer was lost: True, False, or None when the store
    cannot be read. The connection that lost the answer may be dead, and get_conn() keeps it until a query fails, so
    the thread's connection is closed and reopened first."""
    try:
        reset_connections()
        return get_conn().execute("SELECT 1 FROM jobs WHERE id=?", (job_id,)).fetchone() is not None
    except Exception as exc:  # noqa: BLE001 — answered as unknown
        logger.error("Could not look up import %s after its answer was lost: %s (SQLSTATE %s)",
                     job_id, type(exc).__name__, getattr(exc, "sqlstate", None))
        return None


def start_job(
    job_id: str, dest: Path, filename: str, tlp: str | None, pap: str | None,
    *, baseline: StoredBaseline | None = None, imported_by: str | None = None,
    extraction_scope: dict | None = None,
    source_sha256: str | None = None, check_duplicate: bool = False,
    report_source: SourceInfo | None = None,
) -> dict[str, object]:
    """Insert the `jobs` row and hand the file to the pipeline.

    Shared by every ingestion entry point (file upload, pasted text, a
    captured URL — api/routes/upload.py and api/routes/ingest.py) so the
    queue-outcome contract lives in one place instead of three copies that
    have to be kept in sync by hand.

    With a `baseline` the job is in `enrich` mode: its row and the baseline's
    are written in one transaction, before the worker can start.

    `imported_by` is the id of the user who imports the report (None when authentication
    is off): the owner a deletion by an analyst is checked against.

    `extraction_scope` is what `resolve_extraction_scope` returned (None = every type).

    `report_source` is what the source is known to be (pipeline.report_source; None = nothing known, #978).
    """
    from api.queue_loop import notify_job_queued
    from api.worker import run_pipeline_async

    tlp, pap = baseline_markings(baseline, tlp, pap)

    mode = "enrich" if baseline else "full"
    ts = now_iso()
    body_done = False
    try:
        with get_conn() as conn:
            with transaction(conn):
                if check_duplicate:
                    if source_sha256 is None:
                        raise ValueError("A checked import requires a source fingerprint")
                    _check_duplicate(conn, source_sha256, ImportSettings(
                        tlp_level=tlp, pap_level=pap, extraction_scope=extraction_scope, pipeline_mode=mode,
                    ))
                # The administrable settings the job is submitted under (#1447): the active revision, read in
                # this transaction, so the row and its revision agree.  NULL while no revision exists.
                settings_revision, settings_json = freeze_for_job(conn)
                conn.execute(
                    "INSERT INTO jobs (id, original_filename, status, tlp_level, pap_level, pipeline_mode, "
                    "imported_by, extraction_scope_json, source_sha256, settings_revision, settings_json, "
                    "source_info_json, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (job_id, filename, "queued" if check_duplicate else "uploaded", tlp, pap, mode, imported_by,
                     json.dumps(extraction_scope) if extraction_scope is not None else None, source_sha256,
                     settings_revision, settings_json,
                     report_source_module.dumps(report_source) if report_source is not None else None, ts, ts),
                )
                if baseline is not None:
                    # ASCII JSON: a NUL or a lone surrogate in a string is an escape, which PostgreSQL accepts.
                    conn.execute(
                        "INSERT INTO job_baselines (job_id, sha256, size_bytes, report_id, bundle_json, index_json, "
                        "intake_json, validated, created_at, updated_at) VALUES (?,?,?,?,?,?,?,0,?,?)",
                        (job_id, baseline.intake.sha256, len(baseline.raw), baseline.intake.scope_report_id,
                         baseline.raw.decode("utf-8"), baseline.index.to_json(), intake_json(baseline.intake),
                         ts, ts),
                    )
                if check_duplicate:
                    position = _checked_queue_position(conn, job_id)
                    _insert_progress_event(conn, job_id, EVENT_QUEUED, {"status": "queued", "position": position})
                    notify_job_queued(conn)
                body_done = True  # the last statement of the transaction: a failure after it is at COMMIT
    except HTTPException:
        raise
    except Exception as exc:
        if not check_duplicate and not isinstance(exc, PostgresError):
            raise
        # Never str(exc): PostgreSQL's DETAIL quotes the row it refused, report content included.
        logger.error("Could not check or store report import %s: %s (SQLSTATE %s)",
                     job_id, type(exc).__name__, getattr(exc, "sqlstate", None))
        if not body_done:
            # The body failed, so the transaction rolled back: nothing is stored, and the caller removes the source.
            raise HTTPException(503, _IMPORT_NOT_STORED) from None
        # The body was complete and COMMIT failed: it may have been applied, its answer lost. The row decides.
        stored = _stored_after_lost_answer(job_id)
        if stored is None:
            raise ImportOutcomeUnknown() from None
        if not stored:
            raise HTTPException(503, _IMPORT_NOT_STORED) from None
        logger.warning("Import %s is stored although the answer to its COMMIT was lost: it goes on", job_id)
    if baseline is not None:
        log_exclusions(job_id, baseline.intake.excluded)

    if check_duplicate:
        return {"job_id": job_id, "filename": filename, "status": _kick_checked_import(job_id)}

    try:
        outcome = run_pipeline_async(job_id, str(dest), filename)
    except Exception as exc:
        # A database error before the job reached the queue left it "uploaded"
        # forever: no worker takes that status.  It is failed instead, with its
        # reason.  A job the queue already holds will run: it is answered as
        # queued, so that the client does not send the report a second time.
        status = _fail_unqueued_job(job_id)
        if status not in ("queued", "processing"):
            if status == "failed":
                dest.unlink(missing_ok=True)
            raise HTTPException(503, "The job could not be queued — try again in a few minutes.") from exc
        logger.error(f"[jobs] job {job_id} is queued but its start reported an error: "
                     f"{error_text(exc)}")
        outcome = "queued"
    if outcome == "rejected":
        # Preserve the legacy failed history entry, but it no longer has a source.
        with get_conn() as conn:
            conn.execute("UPDATE jobs SET source_sha256=NULL WHERE id=?", (job_id,))
        dest.unlink(missing_ok=True)
        raise HTTPException(503, "The processing queue is full — try again in a few minutes.")

    # "started" keeps reporting "processing" — the value these endpoints have
    # always returned and the frontend switches on. "queued" is reported as
    # itself: answering "processing" for work that has not started is the lie
    # this contract exists to remove.
    status = "queued" if outcome == "queued" else "processing"
    return {"job_id": job_id, "filename": filename, "status": status}
