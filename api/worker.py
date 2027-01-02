"""
Background worker — runs a job through pipeline/orchestrator.py (ADR-0059) in
its own subprocess, with the hooks that tie it to the job store: progress
events, the lease, persistence and Stage 3 crash-resume.
"""
import json
import multiprocessing as mp
import os
import re
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

# Ensure project root is on sys.path so pipeline imports work
_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# Initialize logging
from api.export_reconcile import mark_publication, settle_now
from api.logging_config import error_text, get_logger, one_line

logger = get_logger(__name__)

from api.baseline_store import baseline_sha256, load_baseline, objects_by_id, validate_in_worker
from api.bundle_lint_store import report_columns
from api.db import (
    EVENT_DONE,
    EVENT_QUEUED,
    _insert_progress_event,
    _lock,
    emit_progress,
    get_conn,
    now_iso,
    transaction,
)
from api.job_process import raise_settings_error, run_job
from api.llm_choice import frozen_choice, frozen_vision_choice
from api.paths import output_dir, uploads_dir
from api.run_config import BuildKind, build_record, run_build_record, utc_stamp
from api.run_config_overrides import apply_run_overrides as _apply_run_overrides
from models.schemas import EntityType, Mention, RawEntity, assertion_from_json, assertion_to_json
from pipeline import baseline_stix, bundle_continuity, bundle_export, decisions
from pipeline import report_source as report_source_module
from pipeline.baseline_stix import BaselineBuild, BaselineError, BaselineIndex, Reconciliation
from pipeline.decisions import BASELINE_STIX
from pipeline.env_flags import env_int
from pipeline.orchestrator import (
    STAGE_LABELS,
    Document,
    FileCheckpoint,
    Hooks,
    RunAborted,
    RunOptions,
    build_bundle,
    load_file_bytes,
    lookup_cves,
    run_document,
)
from pipeline.redact import describe_error, redact
from pipeline.stage3_llm import text_choice
from pipeline.vlm import vision_choice

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Worker concurrency and timeout limits
# ---------------------------------------------------------------------------
# Maximum execution time per job in seconds (0 = unlimited)
_MAX_JOB_TIMEOUT = env_int("WORKER_JOB_TIMEOUT", default=1800)  # 30 minutes
# Maximum concurrent jobs (each runs in its own subprocess; <= 0 = no limit).
# 1, as in compose.yaml: a report holds ~4.4 GB (ADR-0037), so the former
# default of 10 asked for ~44 GB and the OOM killer took the workers below
# ~48 GB of RAM.  A host with the memory raises it
# (scripts/measure_cold_start.py suggests a value).
_MAX_CONCURRENT_JOBS = env_int("WORKER_MAX_CONCURRENT", default=1)
# Maximum number of jobs allowed to sit in the queue (0 = unbounded).  Beyond
# this the upload is refused with an explicit error instead of accepting work
# the server has no intention of doing.
_QUEUE_MAX_DEPTH = env_int("API_QUEUE_MAX_DEPTH", default=50)

# Note: WORKER_MAX_MEMORY_MB is no longer used.  RLIMIT_AS is not set because
# it limits virtual address space (not physical RAM), which breaks dlopen() for
# ML libraries that memory-map large .so files.  Physical memory protection is
# provided by subprocess isolation + the OS OOM killer instead.

# The concurrency cap (_MAX_CONCURRENT_JOBS) is enforced by the queue loop in
# api/queue_loop.py, which counts the subprocesses it started (ADR-0046).


def _current_owner(job_id: str) -> str | None:
    """The `worker_id` this job's row carries right now, or None.

    Read once at the start of `_run_pipeline` so the terminal write can later
    confirm nothing reclaimed the job in between (see `_finalize_job`)."""
    with get_conn() as conn:
        row = conn.execute("SELECT worker_id FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row["worker_id"] if row else None


# What is stored of Stage 5's errors: a bundle with thousands of objects can
# fail on thousands of them, and the first few tell the analyst what is wrong.
_MAX_VALIDATION_ERRORS = 20
_MAX_VALIDATION_ERROR_CHARS = 500


def _stored_validation_errors(errors: list[str] | None) -> list[str]:
    """The errors as the job store keeps and the API returns them: the first
    few, each cut short."""
    return [e[:_MAX_VALIDATION_ERROR_CHARS] for e in (errors or [])[:_MAX_VALIDATION_ERRORS]]


def _validation_errors_json(errors: list[str] | None) -> str | None:
    """`jobs.bundle_validation_errors`: the stored errors as a JSON list; NULL
    when there are none."""
    return json.dumps(_stored_validation_errors(errors)) if errors else None


# The job states a finalize refuses (#757): the worker owns the job in them, so a rebuild
# neither reads its rows for a bundle nor publishes one.
FINALIZE_REFUSED_STATUSES = ("uploaded", "queued", "processing")

# How often a running subprocess re-reads its job's status to notice a cancel (#1150):
# reading it on every hook call would put a database round trip in the hot path of every
# stage, and a cancel must be noticed within this period.
_CANCEL_CHECK_S = 5.0


class FinalizeOvertaken(RuntimeError):
    """Review decisions kept landing while `re_run_final_stages` built (#499): every
    build was stale, none was published.  The API answers 409; finalizing again
    once the review settles publishes the bundle."""


class FinalizeRefused(RuntimeError):
    """The job is uploaded, queued or processing (#757), so `re_run_final_stages`
    built and published nothing.  The API answers 409 and names the status."""

    def __init__(self, job_id: str, status: str) -> None:
        self.job_id = job_id
        self.status = status
        super().__init__(f"job {job_id} is {status!r}: finalize waits until the worker is done with it")


class OverridesUnreadable(RuntimeError):
    """The active entity_overrides rows could not be read for the bundle being
    finalized (#1198): fail-soft made no deny row act, so a bundle built now
    could carry a name the analyst explicitly denied.  `re_run_final_stages`
    raises this before building anything — nothing is stored, exported or
    published — and the error is retryable, since the next read may succeed
    (the rebuild request settles in error and a new finalize runs again)."""

    def __init__(self, job_id: str) -> None:
        self.job_id = job_id
        super().__init__(f"job {job_id}: the entity_overrides list could not be read, so no bundle "
                         "was built (a deny row may name a name in it) — retry once the store answers")


class BundleInvalidError(RuntimeError):
    """Stage 5's JSON schemas refused the bundle `re_run_final_stages` just built.

    The bundle is stored with its verdict, but the job is not completed and the
    API does not serve the bundle (409 on GET /bundle).  `errors` are the
    validator's messages as stored: 20 at most, 500 characters each."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = _stored_validation_errors(errors)
        super().__init__("the rebuilt bundle failed STIX schema validation"
                         + (f": {self.errors[0]}" if self.errors else ""))


class _NoBundle(RuntimeError):
    """A run that ended without a bundle; its message is ours."""


def _done_error(exc: BaseException) -> str:
    """What the `done` event of a failed run says.  The event is served: an exception's text can
    quote the report, so it stays in the log, and only messages written here or about a
    setting are given."""
    from pipeline.egress import TlpRefused
    from pipeline.orchestrator import PassagesChanged, StageRequired

    if isinstance(exc, (_NoBundle, TlpRefused, PassagesChanged)):
        return redact(str(exc))
    if isinstance(exc, StageRequired):
        outcome = exc.outcome
        return (f"stage {outcome.stage} ({STAGE_LABELS.get(outcome.stage, '?')}) was required but "
                f"{outcome.status}; the job page's stage report says why")
    status = getattr(exc, "status_code", None)
    code = f" (HTTP {status})" if isinstance(status, int) else ""
    return f"{type(exc).__name__}{code}: the run failed; the server log has the details"


class JobCancelled(RuntimeError):
    """The job was cancelled while this subprocess ran (#1150).

    Raised by the hooks' cancel check and by `_run_pipeline`'s own pre-run check.
    Like RunAborted, it ends the run silently: the cancel route already stored
    the terminal status and the job's done event, so nothing is written here --
    no failure, no result, no event."""

    # A run-stop, not an error: stage1's corrupt-file wrapper lets exceptions
    # carrying this marker through untouched when the cancel check raises this
    # during OCR (#1225).
    run_stop = True


def _lock_undecided_relationships(conn, job_id: str) -> None:
    """Take the job's relationship rows before its `jobs` row, as a review decision does
    (its trigger updates `jobs` last): the two then wait for each other, never deadlock."""
    conn.execute("SELECT id FROM relationships WHERE job_id=? ORDER BY id FOR UPDATE", (job_id,)).fetchall()


def _store_generic_review(conn, job_id: str, held: list[tuple[str, str, str, str]],
                          released: list[str]) -> None:
    """Store what Stage 4 decided on the generic `related-to` rows (ADR-0146), in the
    transaction that publishes the bundle, so Review shows what the bundle holds.

    `held` lists (source, verb, target, reason): these rows go back to pending with the
    reason, unless someone decided them.  `released` lists the ids of rows this rule held
    and no longer does (a rule now sets the verb): kept by default again.  The bundle was
    built with both, so the job's revision follows."""
    for source, verb, target, reason in held:
        conn.execute(
            "UPDATE relationships SET accepted=NULL, decision_origin=NULL, held_reason=? "
            "WHERE job_id=? AND source_value=? AND relationship_type=? AND target_value=? "
            "AND accepted=1 AND (decision_origin IS NULL OR decision_origin IN (?,?))",
            (reason, job_id, source, verb, target, decisions.DEFAULT, decisions.AUTO_POLICY))
    for rel_id in released:
        conn.execute("UPDATE relationships SET accepted=1, decision_origin=?, held_reason=NULL "
                     "WHERE id=? AND job_id=? AND accepted IS NULL", (decisions.DEFAULT, rel_id, job_id))
    conn.execute("UPDATE jobs SET bundle_review_revision=review_revision WHERE id=?", (job_id,))


def _checkpoint_path(job_id: str) -> Path:
    """The Stage 3 checkpoint of a job."""
    return output_dir() / f"{job_id}_stage3.ckpt.json"


def _drop_dead_checkpoint(job_id: str) -> None:
    """Delete the checkpoint, and the answers kept for a partial re-run (ADR-0160), of a job that was cancelled or
    deleted: this run may have saved them after the route removed them.  A job that another worker took over keeps
    its own."""
    try:
        with get_conn() as conn:
            row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
    except Exception as exc:
        logger.warning(f"[cancel] job {job_id}: status not read, the checkpoint stays ({error_text(exc)})")
        return
    if row is None or row["status"] == "cancelled":
        checkpoint = FileCheckpoint(_checkpoint_path(job_id), job_id)
        checkpoint.clear()
        checkpoint.drop_answers()


def _finalize_job(
    job_id: str, status: str, owner_worker_id: str | None, *, bundle_json: str | None = None,
    ledger_json: str | None = None, validation: str | None = None,
    validation_errors: list[str] | None = None, build_json: str | None = None,
    done: dict | None = None, generic_held: list[tuple[str, str, str, str]] | None = None,
) -> bool:
    """Set a job's terminal status, but only if `owner_worker_id` still owns it.

    The owner-checked form also refuses a `cancelled` or `completed` row (#1150, #1259): a
    finalize that arrives after a cancel — or after the analyst completed the report —
    writes nothing over the terminal status its done event already carries.  Every other
    status stands as before.  A job's lease can be reclaimed by
    another worker (api/queue_loop.py's
    lease-based requeue_orphans) while this subprocess is still running --
    CPU starvation on a loaded host can delay the parent's heartbeat past
    WORKER_LEASE_TIMEOUT_S even though this subprocess is alive and about to
    finish. Without this check, a stale subprocess's result could silently
    overwrite whatever the worker that now owns the job writes. Returns False
    (and leaves the row untouched) when the row's worker_id no longer matches
    -- the caller should treat its own result as discarded, not applied.

    `owner_worker_id=None` means no lease was recorded when this run started
    (e.g. a job run outside the queue loop, as most tests do) -- the update
    always applies in that case, matching the historical unconditional write.

    `ledger_json` is written with the bundle it describes (ADR-0061), never
    on its own: a ledger left over from an earlier build would misreport this one.
    So are `validation` (Stage 5's status) and `validation_errors`: a verdict left
    over from an earlier build would clear or condemn this one.  So is
    `build_json`, what built the bundle (ADR-0086), and the job's current
    `review_revision` as the revision it was built from: a finalize that read
    the rows before this write is then refused.

    `generic_held` lists the relationships Stage 4 held (ADR-0146), stored with the bundle
    that leaves them out.

    `done` is the payload of the job's `done` event.  It is stored in the same transaction as the
    status, and only when the update applied: the SSE stream then never sees a terminal status
    without the reason, and a result that was discarded emits no event.

    Leaving `processing` releases the lease (#1259): `worker_id` and `heartbeat_at` are
    cleared by a CASE on the row's current status, so once the run's own finalize moved the
    job to `for_review`, a teardown crash (`_watch` -> `failed`) can no longer match
    `AND worker_id=?` and overwrites nothing — no status, no second `done` event.

    Once the status is committed, no run of this job can start again: its Stage 3 checkpoint is
    deleted then, and only by the run whose update applied (ADR-0158).
    """
    # Two UPDATE forms, each in two variants. With a bundle, the bundle columns and the
    # status change in one statement, so the bundle is never visible without its status.
    # The owner-checked form adds `AND worker_id=?`; its rowcount says whether the row
    # was still this worker's. When the update matched nothing, the result is discarded.
    # The owner-checked form also refuses the terminal `completed` row on top of the
    # `cancelled` one (#1259), and both forms release the lease (worker_id/heartbeat_at
    # cleared by a CASE on the row's current status) when they take the job out of
    # `processing` — so a later stale finalize can no longer match `AND worker_id=?`.
    _LEASE_OUT = (
        "worker_id = CASE WHEN status='processing' THEN NULL ELSE worker_id END, "
        "heartbeat_at = CASE WHEN status='processing' THEN NULL ELSE heartbeat_at END, "
    )
    errors_json = _validation_errors_json(validation_errors)
    lint = report_columns(job_id, bundle_json, ledger_json)
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                if generic_held:
                    _lock_undecided_relationships(conn, job_id)
                if owner_worker_id is None:
                    if bundle_json is not None:
                        conn.execute(
                            "UPDATE jobs SET bundle_json=?, bundle_ledger_json=?, bundle_validation=?, "
                            "bundle_validation_errors=?, bundle_build_json=?, "
                            "bundle_lint_json=?, bundle_lint_counts=?, "
                            "bundle_review_revision=review_revision, "
                            + _LEASE_OUT + "status=?, updated_at=? WHERE id=?",
                            (bundle_json, ledger_json, validation, errors_json, build_json, *lint, status, now_iso(),
                             job_id),
                        )
                    else:
                        conn.execute(
                            "UPDATE jobs SET " + _LEASE_OUT + "status=?, updated_at=? WHERE id=?",
                            (status, now_iso(), job_id),
                        )
                    updated = True
                else:
                    if bundle_json is not None:
                        cur = conn.execute(
                            "UPDATE jobs SET bundle_json=?, bundle_ledger_json=?, bundle_validation=?, "
                            "bundle_validation_errors=?, bundle_build_json=?, "
                            "bundle_lint_json=?, bundle_lint_counts=?, "
                            "bundle_review_revision=review_revision, "
                            + _LEASE_OUT + "status=?, updated_at=? "
                            "WHERE id=? AND worker_id=? AND status<>'cancelled' AND status<>'completed'",
                            (bundle_json, ledger_json, validation, errors_json, build_json, *lint, status, now_iso(),
                             job_id, owner_worker_id),
                        )
                    else:
                        cur = conn.execute(
                            "UPDATE jobs SET " + _LEASE_OUT + "status=?, updated_at=? "
                            "WHERE id=? AND worker_id=? AND status<>'cancelled' AND status<>'completed'",
                            (status, now_iso(), job_id, owner_worker_id),
                        )
                    updated = (cur.rowcount or 0) > 0
                if updated and generic_held:
                    _store_generic_review(conn, job_id, generic_held, [])
                if updated and done is not None:
                    _insert_progress_event(conn, job_id, EVENT_DONE, done)
    if updated:
        FileCheckpoint(_checkpoint_path(job_id), job_id).clear()
        return True
    # Why the update matched nothing: read once more, only on this discarded path --
    # a cancel (#1150) or a completion (#1259) gets its own log tag, a reclaimed lease
    # keeps the old warning.
    with get_conn() as conn:
        row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
    if row is not None and row["status"] in ("cancelled", "completed"):
        logger.info(f"[cancel] job {job_id}: a {status!r} result arrived after the job left "
                    f"processing (status={row['status']!r}) - discarded")
    else:
        logger.warning(
            f"[Worker] job {job_id} was reclaimed by another worker before this "
            f"subprocess (worker_id={owner_worker_id}) could finalize "
            f"status={status!r} - discarding this result"
        )
    return False


def bundle_output_path(job_id: str, report_name: str) -> Path:
    """Per-job path for the exported STIX bundle file.

    The job_id is part of the filename so two uploads that share the same source
    filename (e.g. two different "report.pdf" submissions) don't overwrite each
    other's exported bundle — and deleting one job doesn't clobber the other's
    file on disk.  The DB-stored bundle_json was always per-job; only the
    on-disk export collided.
    """
    return output_dir() / f"{report_name}_{job_id}_bundle.json"


def _ttp_ids_covered(llm_result) -> tuple[set[str], set[str]]:
    """Return (ids, parents) already covered by the normalized LLM TTP set.

    ``llm_result.ttps`` is Stage 3c's output: semantic findings are *already*
    merged into it and parent techniques already subsumed.  Re-persisting the
    raw Stage 2c entities on top therefore double-counts every technique both
    stages found — which is why the review UI showed 65 TTPs for a report whose
    bundle contained 51.

    ids     — canonical ATT&CK ids present (upper-case)
    parents — parents of any sub-technique present (T1027.004 → T1027), so the
              less-precise parent is not reintroduced alongside its child.
    """
    ids = {
        t.mitre_id.upper()
        for t in getattr(llm_result, "ttps", []) or []
        if getattr(t, "mitre_id", None)
    }
    parents = {i.split(".")[0] for i in ids if "." in i}
    return ids, parents


# The LLM's malware, actor, tool and campaign names carry no measured
# confidence.  They were stored at 0.9, at AUTO_ACCEPT_LEVEL, so every one was
# accepted automatically and the review page marked it "auto" as if 90 % sure
# (audit B 8.3.6).  Below the level, they wait for an analyst.  What ships does
# not change: a pending row ships (decisions.SHIPS); a rejected one does not.
# A detector's names keep their own confidences, and calibration (ADR-0051)
# can raise a source past the level once auto_accept_audit has measured it.
LLM_NAME_CONFIDENCE = 0.5


def _stage3r_entity(row: tuple, reconciliation: Reconciliation | None, now: str) -> tuple:
    """An entities row (14 fields) with the four Stage 3r columns appended:
    enrichment_status, baseline_stix_id, decision_origin, decided_at (ADR-0090).
    A row the baseline already holds (MATCHED) is accepted with origin
    `baseline_stix`; its held_reason, if any, stays.  Without a reconciliation
    the four columns are NULL, as they were before."""
    if reconciliation is None:
        return (*row, None, None, None, None)
    status, bid = reconciliation.entity(row[3], row[2])
    if status != baseline_stix.MATCHED:
        return (*row, status, bid, None, None)
    # accepted is field 7; the rest of the row is unchanged.
    return (*row[:7], 1, *row[8:], status, bid, BASELINE_STIX, now)


def _stage3r_relation(row: tuple, reconciliation: Reconciliation | None, now: str) -> tuple:
    """A relationships row (13 fields) with enrichment_status, baseline_stix_id and
    decided_at appended.  A MATCHED one is accepted with origin `baseline_stix`,
    decided now, as an entity is; its assertion_json and held_reason, if any, stay.
    Without a reconciliation the three are NULL, as they were before."""
    if reconciliation is None:
        return (*row, None, None, None)
    status, bid = reconciliation.relation(row[2], row[3], row[4])
    if status != baseline_stix.MATCHED:
        return (*row, status, bid, None)
    # accepted is field 6; assertion_json field 10, decision_origin field 11 and
    # held_reason field 12 keep their values — only the origin changes.
    return (*row[:6], 1, *row[7:10], row[10], BASELINE_STIX, row[12], status, bid, now)


def _without_nul(row: tuple) -> tuple:
    """`row` with the NUL bytes of its text fields removed: PostgreSQL TEXT refuses
    them, and a baseline value (kept verbatim in its intake JSON) can carry one."""
    return tuple(v.replace("\x00", "") if isinstance(v, str) else v for v in row)


def _stored_resolved_away(job_id: str, stored: str | None) -> list[RawEntity]:
    """The entities Stage 2 resolved away, as `extraction_ready` stored them
    (`jobs.resolved_types_json`, #397).  NULL (a job run before migration 15) or
    unreadable gives none; a row whose type is not an EntityType is skipped."""
    if not stored:
        return []
    try:
        rows = json.loads(stored)
        if not isinstance(rows, list):
            raise ValueError("not a list")
    except ValueError as exc:
        logger.warning("[finalize] job %s: the stored type-conflict losers cannot be read (%s); "
                       "the ledger lacks them", job_id, redact(str(exc).splitlines()[0]))
        return []
    out: list[RawEntity] = []
    for row in rows:
        try:
            out.append(RawEntity(value=row["value"], entity_type=EntityType(row["entity_type"]),
                                 source=row["source"]))
        except (ValueError, KeyError, TypeError):
            continue
    return out


# A technique id as Stage 2 writes it: T1059 or T1059.001 (#980).
_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?", re.ASCII)


def _save_entities(job_id: str, raw_entities, llm_result, report_text: str = "",
                   reconciliation: Reconciliation | None = None,
                   owner_worker_id: str | None = None) -> None:
    """Persist Stage 2 IoCs, Stage 2b gazetteer, and Stage 3 LLM entities to the DB.

    With `owner_worker_id`, the DELETE/INSERT run only inside a transaction whose
    first statement is the guard `WHERE id=? AND worker_id=? AND status='processing'`
    (#1259): a job cancelled or reclaimed between the caller's pre-check and this
    save rolls the whole transaction back instead of landing a duplicate set of
    rows — the check and the write are no longer two separate queries.  Raises
    JobCancelled for a cancelled row, RunAborted when the lease was reclaimed.

    TTPs additionally carry the verbatim quote the extractor was asked for
    (ADR-0028) and its resolved offset into `report_text`.  An unlocatable quote
    stores a NULL offset and demotes the grade — it never drops the technique:
    99.4% of unlocatable evidence was measured to be paraphrase of real report
    content rather than invention.

    With a `reconciliation` (Stage 3r, enrich mode) every row carries its status
    against the analyst's baseline, and the baseline's own entities and
    relationships are stored too, pre-accepted (ADR-0090).

    The job's rows are replaced, not added to: a job requeued after Stage 3
    (lease expired, worker drained) runs again from Stage 1 and saves again.
    Only a `processing` job reaches this, so no analyst decision is lost.
    """
    _covered_ids, _covered_parents = _ttp_ids_covered(llm_result)

    rows_ioc = []
    for e in raw_entities:
        # Use the source field from RawEntity (ioc | gazetteer) so provenance is tracked
        source = getattr(e, "source", "ioc")

        # Skip a raw TTP the normalized LLM set already covers (same id, or the
        # parent of a sub-technique it contains) so the review UI matches the
        # bundle instead of listing the same technique once per source.
        if e.entity_type.value == "ttp" and getattr(e, "mitre_id", None):
            _mid = e.mitre_id.upper()
            if _mid in _covered_ids or _mid in _covered_parents:
                continue

        # #980 — an ATT&CK id the bundled release does not hold (a typo, or a
        # technique newer than it) waits for an analyst with its reason, as a
        # ttp_review row does (ADR-0082).  Only Stage 2's own rows are checked
        # here: Stage 3c resolves the techniques the model proposes.
        from pipeline.attack_ids import resolve, unknown_reason

        _aid = (e.mitre_id or e.value or "").strip().upper()
        _held = None
        if source == "ioc" and e.entity_type.value == "ttp" and _TECHNIQUE_ID.fullmatch(_aid):
            if resolve(_aid).status == "unknown":
                _held = unknown_reason(_aid)
        _row: tuple = (
            str(uuid4()), job_id,
            e.value, e.entity_type.value,
            e.context, e.confidence,
            e.mitre_id, None, source,
        )
        # #966 — the entity's mentions as spans of the report's original text,
        # exactly as its extractor recorded them (or the document-level pass).
        from pipeline.object_mentions import mentions_to_json
        _mentions = mentions_to_json(list(getattr(e, "mentions", None) or []))
        # #980 — the sentence or table line where the report writes an ATT&CK id
        # is its evidence, located in the report as a model quote is (ADR-0028):
        # Stage 2's own offset is relative to a refanged chunk, not to the report.
        _quote = (getattr(e, "evidence_text", None) or "").strip() if e.entity_type.value == "ttp" else ""
        if _quote:
            from pipeline.evidence_span import locate
            try:
                _span = locate(_quote, report_text) if report_text else None
            except Exception as exc:   # locating must never fail a job
                logger.warning(f"[Worker] job {job_id}: quote of {e.value} not located: "
                               f"{error_text(exc)}")
                _span = None
            _row = (*_row, _quote, "reported",
                    _span.start if _span is not None else None, _span.end if _span is not None else None)
        # A held row is 15 fields, its reason the 15th (index 14), as in rows_held.
        # Every row carries mentions_json at index 13, whatever its width.
        if _held is not None:
            _row = (*_row, *([None] * (13 - len(_row))), _mentions, _held)
        elif len(_row) == 13:
            _row = (*_row, _mentions)                              # TTP evidence row
        else:
            _row = (*_row, None, None, None, None, _mentions)      # plain row: 4 evidence NULL
        rows_ioc.append(_row)

    # Deliberately heterogeneous: ordinary rows carry 9 fields, TTP rows 13
    # (with their evidence), held rows 14 (their reason last),
    # and they are padded to a common width just before the insert below.
    # The NER stages drop denied names at their own output (ADR-0052); the
    # LLM's name lists are the one source that reaches the store without
    # passing through a stage, so they are filtered here, by the helper the
    # CLI's Stage 4 also uses (pipeline/overrides.without_denied).
    from pipeline.overrides import without_denied

    kept_llm = without_denied(llm_result)
    rows_llm: list[tuple] = []
    # #966 — every LLM name is localized in the report's original text: all of
    # its occurrences, else the span of its verbatim citation (`entity_quotes`,
    # the citation the prompt now asks for).  A name without a locatable
    # citation keeps an empty mention list — "no proof" stays visible.
    from pipeline.object_mentions import MentionIndex, absent_from_quote, entity_mentions, mentions_to_json
    _index = MentionIndex(report_text or "")      # one for every name of the report (#1411)
    _quotes = {q.name.lower(): (q.evidence_text or "").strip()
               for q in getattr(llm_result, "entity_quotes", []) if q.name}

    def _llm_mentions_json(name: str, quote: str | None = None) -> str | None:
        if not report_text or not name:
            return None
        try:
            return mentions_to_json(entity_mentions(report_text, name, quote=quote or None, index=_index))
        except Exception as exc:   # locating must never fail a job
            logger.warning(f"[Worker] job {job_id}: mentions of {name!r} not located: "
                           f"{error_text(exc)}")
            return None

    def _llm_row(name: str, etype: str) -> tuple:
        # 14 fields: the 9 base ones, the 4 evidence ones NULL, mentions_json.  The context, empty
        # otherwise, tells the analyst when the quoted sentence does not contain the name (#966).
        quote = _quotes.get(name.lower())
        return (str(uuid4()), job_id, name, etype, absent_from_quote(name, quote) or "", LLM_NAME_CONFIDENCE,
                None, None, "llm", None, None, None, None, _llm_mentions_json(name, quote))

    # #949 — the sentence that establishes the type of a name Stage 3t checked, as the row's evidence.
    _type_quotes = {(c.name.strip().lower(), c.entity_type): c.quote
                    for c in getattr(llm_result, "entity_checks", None) or []}

    def _with_type_quote(row: tuple) -> tuple:
        quote = _type_quotes.get((str(row[2]).strip().lower(), row[3]))
        if quote is None or len(row) != 14 or row[9] is not None:
            return row
        try:
            span = locate(quote, report_text) if report_text else None
        except Exception as exc:   # locating must never fail a job
            logger.warning(f"[Worker] job {job_id}: quote of {row[2]!r} not located: {error_text(exc)}")
            span = None
        return (*row[:9], quote, "reported", span.start if span else None, span.end if span else None, row[13])

    for name in kept_llm.malware_families:
        rows_llm.append(_llm_row(name, "malware"))
    for name in kept_llm.threat_actors:
        rows_llm.append(_llm_row(name, "threat_actor"))
    for name in kept_llm.tools:
        rows_llm.append(_llm_row(name, "tool"))
    if kept_llm.campaign_name:
        rows_llm.append(_llm_row(kept_llm.campaign_name, "campaign"))
    # ADR-0028 — resolve each TTP quote to an offset in the report.
    from pipeline.evidence_span import locate

    _ttp_evidence: dict[int, tuple[str | None, str | None, int | None, int | None]] = {}
    for _i, ttp in enumerate(llm_result.ttps):
        _quote = (getattr(ttp, "evidence_text", None) or "").strip()
        _label = getattr(ttp, "evidence_label", None)
        _label = getattr(_label, "value", _label) or "reported"
        _start = None
        _end = None
        if _quote and report_text:
            try:
                _span = locate(_quote, report_text)
            except Exception as exc:   # locating must never fail a job
                # ... but it demotes the technique below as if the quote were
                # not in the text: say it was the locator.
                logger.warning(f"[Worker] job {job_id}: quote of {ttp.mitre_id or ttp.technique_name} not located "
                               f"(locator error, graded as not found): {error_text(exc)}")
                _span = None
            if _span is not None:
                # BOTH ends. `evidence_text` is the model's wording and
                # `_normalise` folds curly quotes and whitespace runs, so
                # `start + len(evidence_text)` does not delimit the quote —
                # measured wrong for 68 of 313 stored TTPs. The span does.
                _start = _span.start
                _end = _span.end
            else:
                # The quote is not in the document. Demote one grade rather than
                # drop the technique — see the docstring.
                _label = "inferred" if _label in ("observed", "reported") else _label
        _ttp_evidence[_i] = (_quote or None, _label, _start, _end)

    for _i, ttp in enumerate(llm_result.ttps):
        _ev_text, _ev_label, _ev_start, _ev_end = _ttp_evidence[_i]
        rows_llm.append((
            str(uuid4()), job_id, ttp.technique_name, "ttp",
            ttp.description, 0.9, ttp.mitre_id, None, "llm",
            _ev_text, _ev_label, _ev_start, _ev_end,
            _llm_mentions_json(ttp.technique_name, _ev_text),
        ))

    # ADR-0082 — techniques Stage 3f's selection could not decide, stored
    # pending with the reason: finalize leaves them out until an analyst
    # accepts one.  Graded `gap`: nothing established them.  A technique
    # already stored from another source is not listed twice.
    rows_held: list[tuple] = []
    _stored_ids = {
        (r[6] or "").upper() for r in rows_ioc + rows_llm if r[3] == "ttp"
    }
    _stored_names = {r[2].lower() for r in rows_ioc + rows_llm if r[3] == "ttp"}
    for held_ttp in getattr(llm_result, "ttp_review", None) or []:
        _mid = held_ttp.attack_id.upper() or held_ttp.name.lower()   # some have no id
        if _mid in _stored_ids or (not held_ttp.attack_id and _mid in _stored_names):
            continue
        _stored_ids.add(_mid)
        _quote = (held_ttp.evidence_quote or "").strip() or None
        _start = _end = None
        if _quote and report_text:
            try:
                _span = locate(_quote, report_text)
            except Exception as exc:   # locating must never fail a job
                logger.warning(f"[Worker] job {job_id}: quote of held {held_ttp.attack_id} not located "
                               f"(locator error): {error_text(exc)}")
                _span = None
            if _span is not None:
                _start, _end = _span.start, _span.end
        rows_held.append((
            str(uuid4()), job_id, held_ttp.name or held_ttp.attack_id, "ttp",
            "", 0.9, held_ttp.attack_id or None, None, "llm",
            _quote, "gap", _start, _end,
            _llm_mentions_json(held_ttp.name or held_ttp.attack_id, _quote), held_ttp.reason,
        ))

    rows_rel: list[tuple] = []
    # #1268: the serialized coreference chain of each row, in the same order —
    # written to `relationships.coref_chain_json` when that column exists
    # (migration v0033, reserved by the orchestrator; until it lands the
    # INSERT below stays 16 columns wide and the chain is not stored).
    from pipeline.coref import coref_chain_to_json
    from pipeline.temporal import times_to_json  # before both loops: a report may only have held relationships
    rel_chains: list[str | None] = []
    for rel in llm_result.relationships:
        # evidence_label is an EvidenceLabel enum on the model — store its value
        _label = (
            getattr(rel.evidence_label, "value", rel.evidence_label)
            if getattr(rel, "evidence_label", None) else "reported"
        )
        # Dates as the source states them (ADR-0063); start_time/stop_time
        # stay NULL — the export decides the native bounds at build time.
        # Stored accepted, as they always were — but as the pipeline's
        # default, not anyone's decision (ADR-0058).
        rows_rel.append((
            str(uuid4()), job_id,
            rel.source_value, rel.relationship_type, rel.target_value,
            rel.confidence, 1, rel.evidence_text, _label,
            times_to_json(list(getattr(rel, "times", None) or [])),
            # ADR-0119 (#954, #1194): the status the text states — stored, so the
            # finalize rebuild ships it instead of the explicit default.
            assertion_to_json(getattr(rel, "assertion", None)),
            "default", None,
        ))
        rel_chains.append(coref_chain_to_json(getattr(rel, "coref_chain", None)))
    # ADR-0082 — claims Stage 3d could not decide: pending, nobody's decision
    # yet, with the reason; finalize leaves them out until an analyst accepts.
    for held_rel in getattr(llm_result, "rel_review", None) or []:
        _label = getattr(held_rel.evidence_label, "value", held_rel.evidence_label) or "reported"
        rows_rel.append((
            str(uuid4()), job_id,
            held_rel.source_value, held_rel.relationship_type, held_rel.target_value,
            held_rel.confidence, None, held_rel.evidence_text, _label,
            times_to_json(list(held_rel.times or [])),
            assertion_to_json(getattr(held_rel, "assertion", None)),
            None, held_rel.reason,
        ))
        rel_chains.append(coref_chain_to_json(getattr(held_rel, "coref_chain", None)))

    # #949 — named-entity candidates Stage 3t could not type with a citation
    # located in the report (ADR-0082): stored pending with the reason, graded
    # `gap` like a held technique; finalize leaves them out (decisions.SHIPS)
    # until an analyst accepts one.  A candidate already stored under the same
    # (value, type) from another source is not listed twice.
    rows_held_entities: list[tuple] = []
    _stored_named = {
        (str(r[2]).lower(), r[3]) for r in rows_ioc + rows_llm
        if r[3] in ("malware", "threat_actor", "tool", "campaign")
    }
    for held_ent in getattr(llm_result, "entity_review", None) or []:
        _key = (str(held_ent.name).lower(), held_ent.entity_type)
        if _key in _stored_named:
            continue
        _stored_named.add(_key)
        _quote = (held_ent.quote or "").strip() or None
        _start = _end = None
        if _quote and report_text:
            try:
                _span = locate(_quote, report_text)
            except Exception as exc:   # locating must never fail a job
                logger.warning(f"[Worker] job {job_id}: quote of held entity {held_ent.name!r} "
                               f"not located (locator error): {error_text(exc)}")
                _span = None
            if _span is not None:
                _start, _end = _span.start, _span.end
        rows_held_entities.append((
            str(uuid4()), job_id, held_ent.name, held_ent.entity_type,
            "", 0.9, None, None, held_ent.source or "llm",
            _quote, "gap", _start, _end,
            _llm_mentions_json(held_ent.name, _quote), held_ent.reason,
        ))

    with _lock:
        with get_conn() as conn:
            # Only TTP rows carry evidence (ADR-0028) and only held rows a
            # reason (ADR-0082); every other row is padded here rather than at
            # each of the places they are built.  Rows are 15 fields wide now:
            # 9 base + 4 evidence + mentions_json + held_reason (#966).
            _entity_rows = [
                r if len(r) == 15 else (*r, None) if len(r) == 14 else (*r, None, None, None, None, None, None)
                for r in map(_with_type_quote, rows_ioc + rows_llm)
            ] + rows_held + rows_held_entities
            # Stage 3r (ADR-0090): each row's status against the baseline, then the
            # rows the baseline adds, pre-accepted with origin baseline_stix.
            _now = now_iso()
            _entity_rows = [_stage3r_entity(r, reconciliation, _now) for r in _entity_rows]
            _rel_rows = [_stage3r_relation(r, reconciliation, _now) for r in rows_rel]
            if reconciliation is not None:
                _entity_rows += [
                    (str(uuid4()), job_id, item.value, item.entity_type, "", 1.0,
                     item.mitre_id, 1, baseline_stix.SOURCE, item.evidence_text, None,
                     item.evidence_start, item.evidence_end, None, None,
                     item.status, item.baseline_stix_id, BASELINE_STIX, _now)
                    for item in reconciliation.imported_entities
                ]
                _rel_rows += [
                    (str(uuid4()), job_id, item.source_value, item.relationship_type, item.target_value,
                     1.0, 1, None, None, None, None, BASELINE_STIX, None,
                     item.status, item.baseline_stix_id, _now)
                    for item in reconciliation.imported_relations
                ]
                # baseline-imported relations carry no coref chain
                rel_chains += [None] * len(reconciliation.imported_relations)
            # #1268: append the serialized chain as a 17th field only when the
            # `coref_chain_json` column exists (migration v0033, reserved by the
            # orchestrator — NOT created with this change); without the column
            # the rows stay 16 wide and the INSERT below is byte-identical to
            # before, so a worker never fails on a not-yet-migrated database.
            try:
                from api.migrations import column_exists as _column_exists
                _coref_col = _column_exists(conn, "relationships", "coref_chain_json")
            except Exception as exc:
                logger.warning(f"[coref] job {job_id}: cannot tell whether coref_chain_json exists, "
                               f"chains not stored: {error_text(exc)}")
                _coref_col = False
            if _coref_col:
                _rel_rows = [_without_nul((*r, c)) for r, c in zip(_rel_rows, rel_chains, strict=True)]
            else:
                _rel_rows = [_without_nul(r) for r in _rel_rows]
            _entity_rows = [_without_nul(r) for r in _entity_rows]
            with transaction(conn):
                # #1259 — the ownership guard is IN this transaction, not in a query
                # before it: a cancel/reclaim landing between the two can no longer
                # slip a stale DELETE/INSERT in.  PostgreSQL counts a matched row
                # even when the UPDATE changes nothing, so rowcount carries the guard.
                if owner_worker_id is not None:
                    cur = conn.execute(
                        "UPDATE jobs SET updated_at=updated_at "
                        "WHERE id=? AND worker_id=? AND status='processing'",
                        (job_id, owner_worker_id),
                    )
                    if (cur.rowcount or 0) == 0:
                        row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
                        if row is None or row["status"] == "cancelled":
                            raise JobCancelled
                        raise RunAborted(
                            f"job {job_id} was reclaimed or left processing before its "
                            f"entities were saved (worker_id={owner_worker_id})"
                        )
                # A job run again after Stage 3 rewrites its rows instead of doubling them.
                conn.execute("DELETE FROM entities WHERE job_id=?", (job_id,))
                conn.execute("DELETE FROM relationships WHERE job_id=?", (job_id,))
                # ON CONFLICT DO NOTHING is the portable spelling of INSERT OR IGNORE
                # (SQLite 3.24+ and PostgreSQL, ADR-0045).
                conn.executemany(
                    "INSERT INTO entities "
                    "(id,job_id,value,entity_type,context,confidence,mitre_id,accepted,source,"
                    "evidence_text,evidence_label,evidence_start,evidence_end,mentions_json,held_reason,"
                    "enrichment_status,baseline_stix_id,decision_origin,decided_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT (id) DO NOTHING",
                    _entity_rows,
                )
                if _coref_col:
                    conn.executemany(
                        "INSERT INTO relationships "
                        "(id,job_id,source_value,relationship_type,target_value,"
                        "confidence,accepted,evidence_text,evidence_label,times_json,assertion_json,"
                        "decision_origin,held_reason,enrichment_status,baseline_stix_id,decided_at,"
                        "coref_chain_json) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT (id) DO NOTHING",
                        _rel_rows,
                    )
                else:
                    conn.executemany(
                        "INSERT INTO relationships "
                        "(id,job_id,source_value,relationship_type,target_value,"
                        "confidence,accepted,evidence_text,evidence_label,times_json,assertion_json,"
                        "decision_origin,held_reason,enrichment_status,baseline_stix_id,decided_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT (id) DO NOTHING",
                        _rel_rows,
                    )


def _accepted_on_parent(job_id: str) -> set[tuple[str, str]]:
    """The (value, entity_type) an analyst accepted on the parent job, when this
    rerun inherits its decisions (_apply_inherited_decisions); empty otherwise."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT e.value, e.entity_type FROM jobs j JOIN entities e ON e.job_id = j.parent_job_id "
            "WHERE j.id=? AND j.inherit_decisions=1 AND e.accepted=1 AND e.decision_origin IN (?,?)",
            (job_id, *decisions.HUMAN_ORIGINS),
        ).fetchall()
    return {(r["value"], r["entity_type"]) for r in rows}


def _apply_inherited_decisions(job_id: str) -> None:
    """Re-apply the parent job's review decisions to this rerun's rows (#690).

    Only for a child job created with `inherit_decisions: true` (never the
    default): each parent row the analyst decided (`decision_origin` human) is
    copied onto the child row of the same semantic identity — an entity by
    (value, entity_type), a relationship by (source_value, relationship_type,
    target_value) — and only where the child has no decision yet.  Each copy is
    journaled in `review_decisions` with origin `inherited`, so the review page
    can tell an inherited decision from a fresh one.  Runs before the
    auto-accept, so an inherited decision is never overwritten by it.  A
    failure here leaves the rows pending — safe — and never fails the job.
    """
    from pipeline.decisions import HUMAN_ORIGINS, INHERITED, record

    try:
        with _lock:
            with get_conn() as conn:
                with transaction(conn):
                    row = conn.execute(
                        "SELECT parent_job_id, inherit_decisions FROM jobs WHERE id=?", (job_id,)).fetchone()
                    if not row or not row["inherit_decisions"] or not row["parent_job_id"]:
                        return
                    parent = row["parent_job_id"]
                    decided_at = now_iso()
                    copied = 0
                    entity_rows = conn.execute(
                        "SELECT value, entity_type, accepted FROM entities "
                        "WHERE job_id=? AND accepted IS NOT NULL AND decision_origin IN (?,?)",
                        (parent, *HUMAN_ORIGINS),
                    ).fetchall()
                    for r in entity_rows:
                        copied += record(
                            conn, "entity",
                            "job_id=? AND value=? AND entity_type=? AND (decision_origin IS NULL "
                            "OR decision_origin='default')",
                            (job_id, r["value"], r["entity_type"]),
                            accepted=bool(r["accepted"]), origin=INHERITED, decided_at=decided_at,
                        )
                    rel_rows = conn.execute(
                        "SELECT source_value, relationship_type, target_value, accepted FROM relationships "
                        "WHERE job_id=? AND accepted IS NOT NULL AND decision_origin IN (?,?)",
                        (parent, *HUMAN_ORIGINS),
                    ).fetchall()
                    for r in rel_rows:
                        copied += record(
                            conn, "relationship",
                            "job_id=? AND source_value=? AND relationship_type=? AND target_value=? "
                            "AND (decision_origin IS NULL OR decision_origin='default')",
                            (job_id, r["source_value"], r["relationship_type"], r["target_value"]),
                            accepted=bool(r["accepted"]), origin=INHERITED, decided_at=decided_at,
                        )
        logger.info(f"[rerun] job {job_id}: {copied} review decision(s) inherited from job {parent}")
    except Exception as exc:
        logger.warning(f"[rerun] inherited decisions skipped for job {job_id}: {error_text(exc)}")


def _apply_auto_accept(job_id: str) -> None:
    """Accept the job's high-confidence entities server-side (ADR-0058).

    This used to happen in the browser, the first time anyone opened the
    review page, through the same PATCH an analyst's click used — so the
    store could not tell the two apart.  A failure here leaves the rows
    pending, which is safe: it must never fail the job.
    """
    from pipeline.decisions import apply_auto_accept

    try:
        with _lock:
            with get_conn() as conn:
                # One transaction: the control sample is marked before record()
                # runs, and autocommit would keep those marks if record() failed (#887).
                with transaction(conn):
                    counts = apply_auto_accept(conn, job_id, now_iso())
        logger.info(
            f"[Worker] auto-accept: {counts['accepted']} entities accepted, "
            f"{counts['control_sample']} left pending as control sample"
        )
    except Exception as exc:
        logger.warning(f"[Worker] auto-accept skipped: {error_text(exc)}")


def _load_policy() -> dict | None:
    """The saved relationship policy, or None when none has been saved (or the
    row cannot be read — a job never fails over its policy)."""
    from api.db import load_relationship_policy
    try:
        return load_relationship_policy()
    except Exception as exc:
        logger.warning(f"[Worker] relationship policy not read, building without one: {error_text(exc)}")
        return None


class _WorkerHooks(Hooks):
    """The worker's side of a run (pipeline/orchestrator.py): the job row in
    PostgreSQL, progress events, the lease, the timeout, Stage 3 crash-resume."""

    def __init__(self, job_id: str, owner_worker_id: str | None, started: float,
                 extraction_scope: dict | None = None):
        self.job_id = job_id
        self.owner = owner_worker_id
        self.started = started
        # The job's stored scope (ADR-0117), written into its run config.
        self.extraction_scope = extraction_scope
        # A file that is there when the run starts was left by a run that stopped before its result was stored.
        self.checkpoint = FileCheckpoint(_checkpoint_path(job_id), job_id, self._owns_job)
        # The run config `policy_used` built; None until then, or when it raised.
        self.run_config: dict | None = None
        # Stage 3r's reconciliation; None in full mode.
        self.reconciliation: Reconciliation | None = None
        # Stage 2's type-conflict losers, stored for the finalize ledger (#397).
        self.resolved_away: list[RawEntity] = []
        # -inf: the first check_timeout of a run always reads the job's status (#1150).
        self._cancel_checked_at = float("-inf")

    def progress(self, event: str, data: dict) -> None:
        """Record one progress event of the job."""
        emit_progress(self.job_id, event, data)

    def check_timeout(self) -> None:
        """Raise TimeoutError when the job has run longer than the job timeout. A timeout of 0 or less means no
        limit.  Raise JobCancelled when this run is no longer its job's (#1150): the row is read at most
        every _CANCEL_CHECK_S seconds, so the notice arrives within that period.  The run is no longer its
        job's when the row is gone (the report was deleted -- tour 1, D1), the job was cancelled, or
        another worker holds the lease (fiche decision 4a: `worker_id` different from this worker's)."""
        elapsed = time.monotonic() - self.started
        if _MAX_JOB_TIMEOUT > 0 and elapsed > _MAX_JOB_TIMEOUT:
            raise TimeoutError(f"Job timeout exceeded: {elapsed:.0f}s > {_MAX_JOB_TIMEOUT}s")
        now = time.monotonic()
        if now - self._cancel_checked_at >= _CANCEL_CHECK_S:
            self._cancel_checked_at = now
            try:
                with get_conn() as conn:
                    row = conn.execute("SELECT status, worker_id FROM jobs WHERE id=?", (self.job_id,)).fetchone()
            except Exception as exc:
                # A store that does not answer reads as "not cancelled": the run's next write
                # fails on it anyway, and this check must not invent failures.
                logger.warning(f"[cancel] job {self.job_id}: status not read ({error_text(exc)})")
                return
            # Three signals, deliberately not the fiche's literal "status <> 'processing'":
            # in production _run_pipeline stamps `processing` before the run starts, and every
            # move away from it while the run lives is a cancel or a reclaimed lease -- both
            # caught below.  A broader test would stop callers that run the document directly
            # on a job that is not `processing` (proved on tests/test_alias_wiring_975.py, whose
            # jobs sit in `reviewing`: preuve 38-hook-literal-voisin.txt).  An owner-less hook
            # checks the status alone: it has no identity to lose.
            if (row is None or row["status"] == "cancelled"
                    or (self.owner is not None and row["worker_id"] != self.owner)):
                logger.info(f"[cancel] job {self.job_id}: the run stops, nothing more is written")
                raise JobCancelled

    def _owns_job(self) -> bool:
        """Whether this run may still write the checkpoint of its job.  A store that does not answer counts as yes,
        as in `check_timeout`: no other worker can claim the job from it either."""
        guard, params = self._write_guard()
        try:
            with get_conn() as conn:
                return conn.execute(f"SELECT 1 FROM jobs WHERE id=?{guard}",
                                    (self.job_id, *params)).fetchone() is not None
        except Exception as exc:
            logger.warning(f"[Stage 3] job {self.job_id}: owner not read ({error_text(exc)})")
            return True

    def _write_guard(self) -> tuple[str, tuple]:
        """WHERE fragment that keeps one of this run's intermediate writes on a job it
        still owns and that has not left `processing` (#1259).  With an owner, the
        write is atomic: `AND worker_id=? AND status='processing'` — a cancelled,
        completed or reclaimed job matches nothing and the rowcount says so.  An
        owner-less hook (a document run directly, as tests do) has no identity to
        lose, so it checks the status alone, as `check_timeout` does."""
        if self.owner is not None:
            return " AND worker_id=? AND status='processing'", (self.owner,)
        return " AND status<>'cancelled' AND status<>'completed'", ()

    def _raise_lost_lease(self) -> None:
        """Raise what `check_timeout` would raise for the row as it is now: JobCancelled
        for a deleted or cancelled job, RunAborted when another worker holds the lease (#1259)."""
        with get_conn() as conn:
            row = conn.execute("SELECT status, worker_id FROM jobs WHERE id=?", (self.job_id,)).fetchone()
        if row is None or row["status"] == "cancelled":
            logger.info(f"[cancel] job {self.job_id}: the run stops, nothing more is written")
            raise JobCancelled
        raise RunAborted(
            f"job {self.job_id} was reclaimed or left processing before this write "
            f"(worker_id={row['worker_id'] if row else None}, expected {self.owner})"
        )

    def text_ready(self, text: str, figure_spans: list, figure_provider: str) -> None:
        """Store the report text of the job, then record its figure spans when there are any. The spans are recorded
        after the text, because they index into it.  The UPDATE is guarded by the lease
        (#1259): a cancelled, completed or reclaimed job matches nothing, the run
        stops (JobCancelled/RunAborted) and no stale text is written."""
        guard, params = self._write_guard()
        with _lock:
            with get_conn() as conn:
                cur = conn.execute(
                    f"UPDATE jobs SET report_text=?, updated_at=? WHERE id=?{guard}",
                    (text, now_iso(), self.job_id, *params),
                )
                applied = (cur.rowcount or 0) > 0
                conn.commit()
        if not applied:
            self._raise_lost_lease()
        # Figure provenance is written only after report_text is stored: the
        # spans index into it, and a row pointing at text that was never saved
        # is worse than no row.
        if figure_spans:
            from pipeline.figure_store import save_spans
            n = save_spans(self.job_id, figure_spans, figure_provider)
            logger.info(f"[Stage 1f] {n} figure spans recorded")

    def extraction_ready(self, entities, llm_result, text: str) -> None:
        # _finalize_job's ownership check only guards the terminal write.
        # Saving entities and the LLM result are the first hard-to-undo writes
        # of the run -- and Stage 3's LLM calls are the largest window for a
        # lease to expire and be reclaimed -- so re-check ownership here and
        # abandon the run rather than land a duplicate set of entities under a
        # job another worker now owns.
        """Store the entities and the LLM result of the job, after checking that this worker still owns the job. Raise
        RunAborted when another worker has taken it over."""
        if self.owner is not None and _current_owner(self.job_id) != self.owner:
            logger.warning(
                f"[Worker] job {self.job_id} was reclaimed by another worker before "
                f"Stage 3 results could be saved (worker_id={self.owner}) - discarding this run"
            )
            raise RunAborted
        # A name the report only denies ("we did not observe Mimikatz") is held for the
        # analyst.  In place: Stage 4 builds the run's bundle from these same objects.
        # What the analyst already decided is theirs: a name of their STIX bundle, one their
        # deny list drops (Stage 4 records it as `denied`), one accepted on the parent job.
        from pipeline.entity_negation import hold_denied_names
        from pipeline.overrides import is_denied
        accepted = _accepted_on_parent(self.job_id)
        hold_denied_names(entities, llm_result, text, decisions.DENIED_PRESENCE_REASON,
                          keep=lambda name, etype: (
                              (name, etype) in accepted or is_denied(name, etype)
                              or (self.reconciliation is not None
                                  and self.reconciliation.entity(etype, name)[0] == baseline_stix.MATCHED)),
                          lowered=LLM_NAME_CONFIDENCE)
        # #1259: the guard travels WITH the write — _save_entities runs its
        # DELETE/INSERT in one transaction whose first statement is
        # `WHERE id=? AND worker_id=? AND status='processing'`, so a cancel or a
        # reclaim landing between this pre-check and the save rolls everything back.
        _save_entities(self.job_id, entities, llm_result, report_text=text, reconciliation=self.reconciliation,
                       owner_worker_id=self.owner)
        # A rerun with inherit_decisions takes the parent's decisions over before
        # the auto-accept runs, so an inherited decision is never overwritten (#690).
        _apply_inherited_decisions(self.job_id)
        _apply_auto_accept(self.job_id)
        # Persist the LLM result and Stage 2's type-conflict losers for finalize
        # (#397).  A loser the analyst's baseline holds is stored as
        # `baseline_stix`, the source the CLI ledger gives it (enrich mode).
        losers = []
        for e in self.resolved_away:
            etype = EntityType(e.entity_type).value
            source = e.source
            if (self.reconciliation is not None
                    and self.reconciliation.entity(etype, e.value)[0] == baseline_stix.MATCHED):
                source = BASELINE_STIX
            losers.append({"value": e.value, "entity_type": etype, "source": source})
        resolved_types_json = json.dumps(losers)
        guard, params = self._write_guard()
        with _lock:
            with get_conn() as conn:
                cur = conn.execute(
                    f"UPDATE jobs SET llm_result_json=?, resolved_types_json=?, updated_at=? WHERE id=?{guard}",
                    (llm_result.model_dump_json(), resolved_types_json, now_iso(), self.job_id, *params),
                )
                applied = (cur.rowcount or 0) > 0
                conn.commit()
        if not applied:
            self._raise_lost_lease()

    def type_conflicts_resolved(self, resolved_away: list[RawEntity]) -> None:
        """Keep the entities that Stage 2 resolved away, for the finalize step."""
        self.resolved_away = resolved_away

    def decided_relationships(self) -> set[tuple[str, str, str]]:
        """The stored rows somebody accepted: a decision inherited from the parent report, a match in the
        analyst's bundle, a review made while the run was going on."""
        from pipeline.generic_relations import is_decided
        with get_conn() as conn:
            rows = conn.execute("SELECT source_value, relationship_type, target_value, accepted, decision_origin "
                                "FROM relationships WHERE job_id=? AND accepted=1", (self.job_id,)).fetchall()
        return {(r["source_value"], r["relationship_type"], r["target_value"]) for r in rows if is_decided(r)}

    def baseline_reconciled(self, reconciliation: Reconciliation) -> None:
        """Keep the baseline reconciliation of the job, for the finalize step."""
        self.reconciliation = reconciliation

    def policy(self) -> dict | None:
        """Load the relationship policy for this run: the saved one, or None when none is saved or it cannot be read."""
        return _load_policy()

    def policy_used(self, policy: dict | None) -> None:
        # Record the configuration this bundle was built under (ADR-0024),
        # stamped right after the policy is read, so the snapshot is the policy
        # actually applied rather than whatever the row holds when someone asks.
        """Record the run configuration built from the policy this run applies, in the job's run_config_json. A failure
        is logged and does not stop the run."""
        try:
            from api.run_config import build_run_config
            self.run_config = build_run_config(policy)
            if self.extraction_scope is not None:
                self.run_config["extraction_scope"] = self.extraction_scope
            rc = json.dumps(self.run_config)
            guard, params = self._write_guard()
            with _lock:
                with get_conn() as conn:
                    # #1259: the run-config write carries the same lease guard, so a
                    # stale hook cannot stamp a cancelled/completed/reclaimed job.
                    conn.execute(f"UPDATE jobs SET run_config_json=?, updated_at=? WHERE id=?{guard}",
                                 (rc, now_iso(), self.job_id, *params))
                    conn.commit()
        except Exception as exc:
            logger.warning(f"[run-config] not recorded for job {self.job_id}: {error_text(exc)}")


def _record_stage_report(job_id: str, stages: list[dict], owner_worker_id: str | None = None) -> None:
    """Add which stages ran, were skipped or failed to the job's run config
    (ADR-0059), so a bundle says what produced it.  The UPDATE carries the lease
    guard of #1259 (`worker_id` + `status='processing'` when the caller knows its
    owner), so a stale subprocess cannot stamp a job that left `processing`."""
    try:
        with _lock:
            with get_conn() as conn:
                row = conn.execute("SELECT run_config_json FROM jobs WHERE id=?", (job_id,)).fetchone()
                rc = json.loads(row["run_config_json"]) if row and row["run_config_json"] else {}
                # "stages" is already taken: the models each stage could load.
                rc["stage_report"] = stages
                params: tuple[str, ...] = ()
                if owner_worker_id is not None:
                    guard, params = " AND worker_id=? AND status='processing'", (owner_worker_id,)
                else:
                    guard = " AND status<>'cancelled' AND status<>'completed'"
                conn.execute(f"UPDATE jobs SET run_config_json=? WHERE id=?{guard}",
                             (json.dumps(rc), job_id, *params))
                conn.commit()
    except Exception as exc:
        logger.warning(f"[run-config] stage report not recorded for job {job_id}: {error_text(exc)}")


def log_missing_optional_dependencies() -> None:
    """Log once, at worker start, the optional dependencies this process lacks (#982): OCR, iocextract (IPv6) and
    the spaCy model.  Silent when all are present, and a spaCy model turned off by choice is not missing."""
    from pipeline.stage1_ingestion import ocr_available
    from pipeline.stage2_extraction import nlp_status

    status = nlp_status()
    missing = []
    if not ocr_available():
        missing.append("OCR (tesseract/pdftoppm/pytesseract/pdf2image)")
    if not status["iocextract"]:
        missing.append("iocextract (IPv6)")
    if status["spacy_model"] is None and not status["spacy_skipped"]:
        missing.append("spaCy model")
    if missing:
        logger.warning("optional dependencies missing: " + ", ".join(missing))


def _stored_extraction_scope(raw: str | None) -> dict | None:
    """The scope `start_job` stored (ADR-0117): None for every type.  A value that does not parse raises
    ValueError, which fails the job: a run never silently extracts every type instead."""
    from api.routes._common import stored_extraction_scope
    return stored_extraction_scope(raw)


def _run_pipeline(job_id: str, file_path: str, original_filename: str,
                  owner_worker_id: str | None = None) -> None:
    """
    Run the full pipeline for a job (pipeline/orchestrator.py, ADR-0059) with
    the worker's hooks: timeout, lease, persistence, progress, crash-resume.
    """
    # Slot acquisition belongs to the parent process (run_pipeline_async); this
    # subprocess holds its own fresh copy of the counter, so checking here would
    # always pass and the check that used to live here was dead code.
    start_time = time.monotonic()
    export_mark: Path | None = None
    _owner_worker_id: str | None = None

    try:
        # RLIMIT_AS (virtual address space) is intentionally NOT set here.
        #
        # A modern Python ML process maps 8–20 GB of virtual address space through
        # dlopen() / mmap() for shared libraries (scipy, torch, transformers .so
        # files), numpy arrays, and HuggingFace memory-mapped model weights — even
        # when physical RAM usage is only 2–4 GB.  Setting RLIMIT_AS too low causes
        # dlopen() to fail with ENOMEM ("failed to map segment from shared object"),
        # which is a hard import error that silently breaks entire pipeline stages.
        #
        # Physical-memory protection is provided by two other mechanisms:
        #   1. Subprocess isolation — a crash (std::bad_alloc → SIGABRT, or the OS
        #      OOM killer → SIGKILL) only terminates the worker subprocess.  The
        #      parent's watcher thread detects exit code ≠ 0 and writes
        #      status=failed so the frontend updates immediately.
        #   2. WORKER_JOB_TIMEOUT — jobs that run too long are cancelled via
        #      _WorkerHooks.check_timeout.
        #
        # If you still need a hard memory cap (e.g. on a shared server), use
        # systemd's MemoryMax= or Docker's --memory flag at the container level
        # rather than RLIMIT_AS inside Python.

        # A rerun's validated overrides become this subprocess's environment
        # before any stage reads it (#690); an invalid stored value raises here
        # and fails the job through the generic handler below.
        # #1447: the settings the job was submitted under, then the rerun's overrides, which win over them.
        # run_job applied both before the import: what stopped it there fails the job here.
        from api.admin_settings import apply_job_settings
        raise_settings_error()
        apply_job_settings(job_id)
        _apply_run_overrides(job_id)

        # Anti-resurrection (#1150): a cancel committed between the claim and this stamp
        # keeps the job cancelled -- the conditional UPDATE below never turns a `cancelled`
        # row back into `processing`, nor, under a lease, a failed or completed one (#1563); this
        # subprocess then leaves without writing anything, exactly as for a run aborted by RunAborted.
        with _lock:
            with get_conn() as conn:
                # #1259: when this subprocess was spawned with a lease, the stamp also
                # requires it — a stale subprocess whose lease was reclaimed can no
                # longer turn the row back into `processing`.
                if owner_worker_id is None:
                    cur = conn.execute(
                        "UPDATE jobs SET status='processing', updated_at=? WHERE id=? AND status <> 'cancelled'",
                        (now_iso(), job_id),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE jobs SET status='processing', updated_at=? "
                        "WHERE id=? AND worker_id=? AND status IN ('queued', 'processing')",
                        (now_iso(), job_id, owner_worker_id),
                    )
                conn.commit()
        if (cur.rowcount or 0) == 0:
            logger.info(f"[cancel] job {job_id}: cancelled or reclaimed before the run could start - "
                        "leaving without writing")
            raise JobCancelled
        _owner_worker_id = owner_worker_id if owner_worker_id is not None else _current_owner(job_id)

        # A baseline (ADR-0090) was read without the JSON schemas, which take
        # seconds per thousand objects; they run here, once.  A bundle that
        # fails now (the chosen Report itself) fails the job: no silent fallback
        # to the full mode.
        validate_in_worker(job_id)

        # TLP / PAP markings selected at upload time.
        with get_conn() as conn:
            row = conn.execute("SELECT tlp_level, pap_level, extraction_scope_json, source_info_json FROM jobs "
                               "WHERE id=?", (job_id,)).fetchone()
        scope = _stored_extraction_scope(row["extraction_scope_json"] if row else None)
        loaded = load_baseline(job_id)
        document = Document(
            file_path=file_path,
            original_filename=original_filename,
            tlp_level=row["tlp_level"] if row else None,
            pap_level=row["pap_level"] if row else None,
            extraction_types=frozenset(scope["types"]) if scope is not None else None,
            report_source=report_source_module.loads(row["source_info_json"] if row else None),
            baseline=loaded[0] if loaded is not None else None,
            baseline_objects=loaded[1] if loaded is not None else None,
        )
        document.output_path = str(bundle_output_path(job_id, document.report_name))

        hooks = _WorkerHooks(job_id, _owner_worker_id, start_time, extraction_scope=scope)
        # Stage 5 writes the export before this run stores its bundle, and the store may
        # refuse it (a cancel, a lost lease): the mark has the file settled (#1508).
        export_mark = mark_publication(job_id, document.output_path)
        from pipeline.orchestrator import StageRequired
        try:
            result = run_document(document, RunOptions.from_env(), hooks)
        except StageRequired as exc:
            # The stage that stopped the run (an unreadable document, #982) is in
            # the stage report the job page reads, not only in the progress event.
            _record_stage_report(job_id, [exc.outcome.as_dict()], _owner_worker_id)
            raise
        _record_stage_report(job_id, result.stage_report(), _owner_worker_id)
        if result.bundle is None:
            raise _NoBundle("the run produced no bundle (Stage 4 did not run)")

        baseline_build = result.baseline_build
        bundle_json = baseline_stix.serialize_bundle(
            result.bundle, baseline_build.verbatim if baseline_build is not None else None)
        ledger_json = json.dumps(result.ledger) if result.ledger is not None else None
        if result.validation == "invalid":
            # Nothing is published at this stage: the job waits for review either
            # way, and the API refuses to serve this bundle until a rebuild is valid.
            logger.warning(f"[Worker] job {job_id}: the bundle failed STIX schema validation "
                           f"({len(result.validation_errors)} error(s)); it is not served until "
                           "a rebuild passes")
        if not _finalize_job(job_id, "for_review", _owner_worker_id,
                             bundle_json=bundle_json, ledger_json=ledger_json,
                             validation=result.validation, validation_errors=result.validation_errors,
                             build_json=json.dumps(run_build_record(
                                 hooks.run_config,
                                 baseline_sha256=baseline_sha256(job_id) if loaded is not None else None,
                                 # A run builds from every extracted row: mode "all" (ADR-0111).
                                 export_mode=decisions.EXPORT_MODE_ALL)),
                             generic_held=[(h.source_value, h.relationship_type, h.target_value, h.reason)
                                           for h in result.generic_held],
                             done={"status": "for_review"}):
            return

    except JobCancelled:
        # Cancelled meanwhile (#1150): the cancel route stored the terminal status and its
        # done event in its own transaction; this run leaves without writing anything, as for
        # RunAborted -- no failure, no result, no event.
        logger.info(f"[cancel] job {job_id}: the run stopped on the cancel - nothing was written")
        return
    except RunAborted:
        return
    except BaselineError as exc:
        # The baseline cannot be used (ADR-0090): the analyst's bundle is at fault, not the
        # code, so the reason is the message and there is no traceback to read.
        reason = redact(str(exc))
        _finalize_job(job_id, "failed", _owner_worker_id, done={"status": "failed", "error": reason})
        logger.warning(f"[Worker] job {job_id}: the baseline cannot be used: {one_line(reason)}")
    except TimeoutError as exc:
        error_msg = redact(str(exc))
        _finalize_job(job_id, "failed", _owner_worker_id, done={"status": "failed", "error": error_msg})
        logger.error(f"[Worker TIMEOUT] job {job_id}: {error_msg}")
    except Exception as exc:
        import traceback
        error_msg = "\n".join(redact(line) for line in traceback.format_exc().splitlines())
        _finalize_job(job_id, "failed", _owner_worker_id, done={"status": "failed", "error": _done_error(exc)})
        logger.error(f"[Worker ERROR] job {job_id}: {error_msg}")
    finally:
        if export_mark is not None:
            settle_now(export_mark)
        _drop_dead_checkpoint(job_id)
        # No need to reset RLIMIT_AS — this subprocess is about to exit.  The
        # parent's watcher thread reports the exit to the queue loop.
        logger.info(f"[Worker] Subprocess finished for job {job_id}")


def _subprocess_entry(job_id: str, file_path: str, original_filename: str,
                      owner_worker_id: str | None = None) -> None:
    """
    Entry point for the isolated worker subprocess.

    This function runs inside a fresh Python interpreter (mp.get_context("spawn")).
    Setting thread-count env vars here — before any ML library import — limits the
    number of OpenMP/MKL worker threads each model spawns, which is the primary
    lever for reducing peak resident memory on CPU-only inference.

    RLIMIT_AS is applied inside _run_pipeline; it now correctly limits only this
    subprocess, not the uvicorn process.
    """
    # Ctrl+C reaches the whole process group. Only the supervisor (api/queue_loop.py main) handles SIGINT:
    # it drains, then requeues what is left. This child stops on the SIGTERM the supervisor sends (#748).
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # ── Thread-count caps ────────────────────────────────────────────────────
    # Each OpenMP worker allocates its own BLAS workspace.  2 threads is a
    # reasonable default for WSL/single-socket CPU inference.  Users who have
    # more RAM can raise this via env vars before starting the server.
    os.environ.setdefault("OMP_NUM_THREADS", "2")
    os.environ.setdefault("MKL_NUM_THREADS", "2")
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "2")
    # HuggingFace fast tokenizers spawn a Rust thread pool; disable parallelism
    # for batches of 1 (standard pipeline use case) to save ~200-400 MB.
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

    _run_pipeline(job_id, file_path, original_filename, owner_worker_id)


def _upload_path_for(job_id: str) -> str | None:
    """The uploaded file for a job: uploads/<job_id>.<ext>, or None if it is gone.

    Looked up by id rather than passed around, so a worker container that only
    shares the uploads volume with the API can find it (ADR-0046).
    """
    try:
        matches = sorted(uploads_dir().glob(f"{job_id}.*"))
        # A URL capture leaves {job_id}.pdf (the archive the source viewer shows)
        # beside {job_id}.txt, the text the pipeline reads (ADR-0029): the text wins.
        if any(m.suffix == ".pdf" for m in matches):
            texts = [m for m in matches if m.suffix == ".txt"]
            if texts:
                return str(texts[0])
        if matches:
            return str(matches[0])
    except Exception as exc:
        logger.warning(f"Failed to resolve upload path for {job_id}: {error_text(exc)}")
    return None


def _spawn_job(job_id: str, file_path: str, original_filename: str,
               on_exit: Callable[[str], None]) -> mp.process.BaseProcess:
    """Start the isolated pipeline subprocess for one job and watch it.

    The queue loop (api/queue_loop.py, ADR-0046) decides WHEN a job runs and
    how many run at once; this function only knows HOW: a `spawn`-context
    process — the memory and crash boundary of ADR-0002 — plus a watcher thread
    that turns a crash into a `failed` status and, in every case, calls
    `on_exit(job_id)` so the loop frees the slot and claims the next job.
    """
    logger.info(f"[Worker] Spawning isolated subprocess for job {job_id}")

    # Captured now, right after the queue loop's claim (api/queue_loop.py's
    # claim_next_queued already set worker_id on this row before calling us),
    # so the crash-path finalization below can use the same ownership check
    # _run_pipeline uses -- without this, a crash-triggered write is the most
    # realistic way to hit the exact race that check exists to close: a lease
    # can expire and be reclaimed by another worker while THIS subprocess is
    # still alive and CPU/memory-starved, then get OOM-killed.
    # The loop passes its own claim (queue_loop.claimed_by) rather than the row's
    # owner, which may already be another loop's: then the launch is abandoned (#491).
    from api import queue_loop

    claimed = queue_loop.claimed_by.get()
    if claimed is None:
        owner_worker_id = _current_owner(job_id)
    else:
        owner_worker_id = claimed
        if _current_owner(job_id) != claimed:
            raise queue_loop.ClaimLost(
                f"job {job_id} is no longer claimed by worker_id={claimed} (reclaimed or requeued)")

    ctx = mp.get_context("spawn")
    proc = ctx.Process(
        target=run_job,
        args=(job_id, file_path, original_filename, owner_worker_id),
        daemon=True,
        name=f"pipeline-{job_id}",
    )
    proc.start()
    logger.debug(f"[Worker] Subprocess pid={proc.pid} started for job {job_id}")

    _SIGNAL_NAMES: dict[int, str] = {
        -6:  "SIGABRT (std::bad_alloc or abort() in a native library)",
        -9:  "SIGKILL (OS out-of-memory killer)",
        -11: "SIGSEGV (segmentation fault in native code)",
    }

    def _watch(p: mp.Process, jid: str) -> None:
        p.join()
        code = p.exitcode
        if code == 0:
            logger.info(f"[Worker] Subprocess for job {jid} exited cleanly")
        else:
            reason = (
                _SIGNAL_NAMES.get(code, f"exit code {code}")
                if code is not None
                else "unknown (process has no exit code)"
            )
            logger.error(f"[Worker] Subprocess for job {jid} crashed: {reason}")
            try:
                _finalize_job(jid, "failed", owner_worker_id, done={
                    "status": "failed",
                    "error": (
                        f"Pipeline worker process terminated unexpectedly ({reason}). "
                        "The document may require more memory than is available. "
                        "Try a smaller file, lower WORKER_MAX_CONCURRENT or raise the container's "
                        "memory limit, or set "
                        "SKIP_HEAVY_MODELS=1 to disable ML models and use regex-only extraction."
                    ),
                })
            except Exception as exc:
                logger.error(
                    f"[Worker] Could not update job {jid} status after subprocess crash: {error_text(exc)}"
                )
        try:
            on_exit(jid)
        except Exception as exc:
            logger.error(f"[Worker] on_exit hook failed for job {jid}: {error_text(exc)}")

    watcher = threading.Thread(
        target=_watch,
        args=(proc, job_id),
        daemon=True,
        name=f"watcher-{job_id}",
    )
    watcher.start()
    return proc


def run_pipeline_async(job_id: str, file_path: str, original_filename: str) -> str:
    """Queue a job, and start it right away when this process runs the pipeline.

    Returns:
        "started"  — role `all` and a slot was free: the subprocess is running
        "queued"   — the job waits in the `jobs` table, for a worker process
                     (role `api`) or for a free slot (role `all`)
        "rejected" — the queue is deeper than API_QUEUE_MAX_DEPTH; the job is
                     marked failed and the caller answers 503

    `file_path` is kept for the callers' sake: the worker locates the upload
    by job id under uploads/, which is the directory a worker container shares
    with the API (ADR-0046).
    """
    from api import queue_loop

    # The count and the passage to `queued` happen in ONE transaction under the
    # same PostgreSQL advisory lock the checked imports take (#682 —
    # _checked_queue_position takes (682, 1)): without it, two imports starting
    # together could both count the same free slots and both queue past
    # API_QUEUE_MAX_DEPTH (#1114).  The lock is transaction-scoped, so it also
    # serialises this process's API and worker against each other.
    rejected = False
    with get_conn() as conn:
        with transaction(conn):
            conn.execute("SELECT pg_advisory_xact_lock(682, 1)")
            queued = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status='queued'").fetchone()[0])
            if _QUEUE_MAX_DEPTH > 0 and queued >= _QUEUE_MAX_DEPTH:
                conn.execute("UPDATE jobs SET status='failed', updated_at=? WHERE id=?", (now_iso(), job_id))
                _insert_progress_event(conn, job_id, EVENT_DONE, {
                    "status": "failed",
                    "error": f"Queue is full ({_QUEUE_MAX_DEPTH} jobs waiting) — try again later"
                })
                # A job that never runs keeps no baseline (up to 20 MB) in the store.
                conn.execute("DELETE FROM job_baselines WHERE job_id=?", (job_id,))
                rejected = True
            else:
                conn.execute("UPDATE jobs SET status='queued', updated_at=? WHERE id=?", (now_iso(), job_id))
                position = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status='queued'").fetchone()[0])
                _insert_progress_event(conn, job_id, EVENT_QUEUED, {
                    "status": "queued",
                    "position": position
                })
                queue_loop.notify_job_queued(conn)
    if rejected:
        logger.warning(f"[Worker] Job {job_id} rejected — queue full")
        return "rejected"

    if queue_loop.role() != "all":
        logger.info(f"[Worker] Job {job_id} queued for a worker process")
        return "queued"

    # This process runs the pipeline: kick the loop so that a free slot starts
    # the job before the response is written — the "processing" answer the UI
    # already knows — instead of on the next poll.
    try:
        queue_loop.start_embedded().kick()
    except Exception as exc:
        logger.error(f"[Worker] Could not kick the queue loop: {error_text(exc)}")
    # The job is queued by now: this read only picks the answer's wording, so a
    # database error here must not reach the route, which would delete the
    # upload of a job the queue will run (#439).
    try:
        row = get_conn().execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[Worker] Could not read the status of queued job {job_id}: {error_text(exc)}")
        return "queued"
    return "started" if row and row["status"] == "processing" else "queued"


def _stored_newer_build(job_id: str, revision: int, *, complete: bool) -> str | None:
    """The bundle that stands when `re_run_final_stages` read the rows at
    `revision` and a build from a newer revision is stored (ADR-0086).

    `complete`: the analyst's Finalize, which completes the job with that
    bundle unless its verdict is invalid.  Raises `BundleInvalidError` with the
    STORED errors when the stored verdict is invalid.  None when the job no
    longer exists, or no build newer than `revision` is stored (#499)."""
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                if complete:
                    conn.execute(
                        "UPDATE jobs SET status='completed', updated_at=? "
                        "WHERE id=? AND bundle_review_revision > ? AND bundle_validation IS DISTINCT FROM 'invalid' "
                        "AND status NOT IN ('uploaded','queued','processing')",
                        (now_iso(), job_id, revision))
                stored = conn.execute(
                    "SELECT bundle_json, bundle_validation, bundle_validation_errors, bundle_review_revision "
                    "FROM jobs WHERE id=?", (job_id,)).fetchone()
    if stored is None:
        return None
    # Not newer: the stored bundle stands for nothing here, and returning it would present an
    # older bundle as this finalize's result.  The caller rebuilds when the rows moved on (#499).
    if stored["bundle_review_revision"] is None or stored["bundle_review_revision"] <= revision:
        return None
    logger.info(f"[finalize] job {job_id}: rows read at revision {revision}, but a build from a newer "
                "revision is stored; nothing published")
    if stored["bundle_validation"] == "invalid":
        try:
            errors = json.loads(stored["bundle_validation_errors"] or "[]")
        except ValueError:
            errors = []         # a damaged column must not turn a refused build into a 500
        raise BundleInvalidError([e for e in errors if isinstance(e, str)] if isinstance(errors, list) else [])
    return stored["bundle_json"]


def _job_status(job_id: str) -> str | None:
    """The job's status as stored now, or None when the job does not exist."""
    with _lock:
        with get_conn() as conn:
            row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row["status"] if row else None


def _review_moved_on(job_id: str, revision: int) -> bool:
    """Whether the job's decisions changed after `revision` was read (False when the job is gone)."""
    with _lock:
        with get_conn() as conn:
            row = conn.execute("SELECT review_revision FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row is not None and row["review_revision"] != revision


# A finalize overtaken by a decision builds again (#499), at most this many times:
# decisions landing faster than a build must not keep the finalize looping.
_MAX_REBUILDS = 3


def _continuity_json(raw: str | None, job_id: str, what: str):
    """The stored bundle or ledger, read for the ids and dates a rebuild keeps (#1848); None when it cannot be read."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        logger.warning("[finalize] job %s: the stored %s cannot be read: this build keeps no ids or dates from it",
                       job_id, what)
        return None


def re_run_final_stages(job_id: str, quick: bool = False, *, mode: str | None = None,
                        publish: bool = True, _rebuilds: int = 0, _sink: dict | None = None) -> str | None:
    """
    Re-runs Stage 4+5 using the accepted entities currently in the DB.
    Returns the new bundle JSON, or None when the job does not exist (or was deleted
    before the bundle was published).  Raises FinalizeRefused, before any work, for a
    job that is uploaded, queued or processing (#757): nothing is built or written.
    Raises OverridesUnreadable when the read of entity_overrides failed for this
    bundle (#1198): nothing is built, stored or exported either, so no bundle can
    carry a name an active deny row refuses — the error is retryable, the next
    finalize re-reads the table.

    quick=True  — used by the auto-finalize (background debounce): it leaves the
                  job's status alone.  The auto-finalize runs 4 s after every
                  review edit, and it used to mark the report completed, so a
                  report left "Reviewing" after its analyst's first click.
                  The manual Finalize button passes quick=False: the rebuild
                  also completes the job.

    mode — the export mode of this build (ADR-0111, #929): "all" (SHIPS, the
                  default) or "reviewed_only" (only rows with a recorded positive
                  decision, `accepted = 1`).  Without it, the stored bundle's mode
                  is kept (a per-report setting sticks), else the installation
                  default EXPORT_MODE.  The mode is stamped into the bundle and
                  the rows it leaves out are recorded in the ledger.

    publish=False — build and return the bundle without storing it or writing
                  the export file (the on-demand second export of
                  GET /bundle?mode=…).  The revision guards below still apply to
                  the read, but nothing is published.

    The bundle is stored with Stage 5's verdict (`bundle_validation`).  One the
    schemas refuse ("invalid") never completes a job, whatever `quick` says: a
    `completed` job goes back to `for_review`, and `BundleInvalidError` is
    raised.  "unverified" (schemas missing) completes as before.  The verdict is
    also stamped into the bundle on the Report (`x_ctiparsor_validation`,
    ADR-0111 option A, #930), and the review status of each object beside it.

    The rows are read in one snapshot, with the job's `review_revision`; the
    bundle, ledger, verdict, build record (`bundle_build_json`) and that
    revision are published by one conditional UPDATE (ADR-0086).  A build from
    an older revision than the stored bundle's is refused, so a slow finalize
    never overwrites a newer one.  The refused build returns the stored bundle
    instead: the full finalize completes the job with it, and a stored invalid
    verdict raises `BundleInvalidError` with the stored errors; the refused
    build's own verdict is not acted on.  A build the job's current revision has
    overtaken (a decision landed while it was built, #499) is not published
    either, and the finalize builds again from the rows as they stand.  Only a
    build that publishes writes the export file in output/ (never served: the
    job store is authoritative).

    Entity sources stored during the pipeline:
      ioc       – regex-extracted IoC (Stage 2)
      gazetteer – MITRE name dictionary (Stage 2b)
      semantic  – embedding TTP match (Stage 2c)
      cyner     – CyNER cybersecurity NER (Stage 2d)
      gliner    – GLiNER zero-shot NER (Stage 2e)
      llm       – LLM extraction (Stage 3)
      manual    – reviewer-added via "Add as entity"

    Previously only source='ioc' and source='llm' were read, so accepted
    entities from all other sources — including every manually added entity —
    were silently dropped from the final bundle.  The fix reads all sources
    and routes each entity by its entity_type to the correct STIX path.
    """
    import sys
    from pathlib import Path
    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))

    from pipeline.generic_relations import GenericReview, is_decided, is_generic_hold
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage4b_graph_completion import (
        HELD_FOR_REVIEW,
        NOT_REVIEWED,
        REJECTED_BY_ANALYST,
        RefusedRelationship,
    )
    from pipeline.stage5_validation import INVALID, stage_export, validate_without_trusted

    def _held_as_generic(row) -> bool:
        return row["accepted"] is None and is_generic_hold(row["held_reason"])

    with _lock:
        with get_conn() as conn:
            # One snapshot, so the rows agree with the revision read with them
            # whatever the analyst decides while the bundle is being built.
            with transaction(conn, snapshot=True):
                job = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
                if not job:
                    return None
                # A job the worker holds is not finalized: refused before any rows are read (#757).
                if job["status"] in FINALIZE_REFUSED_STATUSES:
                    raise FinalizeRefused(job["id"], job["status"])
                # The id the database holds (a uuid the server generated), not the
                # request's string: it names the bundle file and goes into the log.
                job_id = job["id"]
                report_text = job["report_text"] or ""
                revision = job["review_revision"]
                # The stored bundle and its ledger: the rebuild keeps their ids and dates (#1848).
                previous_bundle = job["bundle_json"]
                previous_ledger_json = job["bundle_ledger_json"]

                # The export mode of this build (ADR-0111): the caller's `mode`, else
                # the stored bundle's mode (a per-report setting sticks), else the
                # installation default EXPORT_MODE.
                mode = bundle_export.resolve_export_mode(mode, job["bundle_build_json"])
                ship = decisions.ship_predicate(mode)
                withheld = decisions.withheld_predicate(mode)

                # ALL accepted/unreviewed entities regardless of source
                all_entity_rows = conn.execute(
                    "SELECT * FROM entities WHERE job_id=? AND " + ship,
                    (job_id,),
                ).fetchall()

                # ALL accepted/unreviewed relationships (DB is authoritative —
                # includes every manual addition, edit, or deletion from the UI)
                rel_rows = conn.execute(
                    "SELECT * FROM relationships WHERE job_id=? AND " + ship,
                    (job_id,),
                ).fetchall()

                # The relationships that do not ship in this mode, rejected or
                # not decided: graph completion may not add them back (ADR-0013,
                # amendment 2026-10-26; in `reviewed_only`, ADR-0111: a pending
                # row's triple is refused like a rejected one).  Every row, a
                # baseline import's too: whoever stated it, the analyst ruled it
                # out — or nobody has read it yet.
                withheld_rel_rows = conn.execute(
                    "SELECT * FROM relationships WHERE job_id=? AND " + withheld,
                    (job_id,),
                ).fetchall()

                # The generic `related-to` rows this rule held (ADR-0146) are judged again: a
                # rule of the policy, or a corrected type, may have named the link since.
                if mode == decisions.EXPORT_MODE_ALL:
                    generic_rows = [row for row in withheld_rel_rows if _held_as_generic(row)]
                    rel_rows = [*rel_rows, *generic_rows]
                    withheld_rel_rows = [row for row in withheld_rel_rows if not _held_as_generic(row)]

                # The rows the mode leaves out: their names keep no alias (#975), in every
                # mode, and in `reviewed_only` they are the rows the ledger records (ADR-0111 §5).
                withheld_entity_rows = conn.execute(
                    "SELECT value, entity_type, accepted, held_reason, decision_origin "
                    "FROM entities WHERE job_id=? AND " + withheld,
                    (job_id,),
                ).fetchall()
                excluded_entity_rows = withheld_entity_rows if mode != decisions.EXPORT_MODE_ALL else []
                # The per-state counts stamped on the Report.
                summary = bundle_export.review_counts(conn, job_id)

                # The rejected entity rows, for the JSON-blob fields below.
                rejected_rows = conn.execute(
                    "SELECT value, entity_type, mitre_id FROM entities "
                    "WHERE job_id=? AND accepted=0",
                    (job_id,),
                ).fetchall()

                # The analyst's baseline (ADR-0090), for an enrich job: its row, and the
                # baseline objects the analyst rejected.  An object leaves only when all
                # its rows are rejected: a pending row keeps it.
                baseline_row = None
                baseline_rejected: list = []
                if job["pipeline_mode"] == "enrich":
                    baseline_row = conn.execute(
                        "SELECT sha256, index_json, bundle_json FROM job_baselines WHERE job_id=?",
                        (job_id,),
                    ).fetchone()
                    if baseline_row is None:
                        # A job the full queue refused keeps no baseline (lot 2): its
                        # bundle is built without one, and its imported rows still
                        # stay out (below), so nothing is invented from them.
                        logger.warning("[finalize] job %s is in enrich mode but holds no baseline: "
                                       "the bundle is built without it", job_id)
                    baseline_rejected = conn.execute(
                        "SELECT baseline_stix_id FROM entities WHERE job_id=? AND baseline_stix_id IS NOT NULL "
                        "GROUP BY baseline_stix_id HAVING COUNT(*) = SUM(CASE WHEN accepted = 0 THEN 1 ELSE 0 END) "
                        "UNION "
                        "SELECT baseline_stix_id FROM relationships WHERE job_id=? AND baseline_stix_id IS NOT NULL "
                        "GROUP BY baseline_stix_id HAVING COUNT(*) = SUM(CASE WHEN accepted = 0 THEN 1 ELSE 0 END)",
                        (job_id, job_id),
                    ).fetchall()

    # ── The baseline's share (ADR-0090, Stage 4 merge) ────────────────────────
    #
    # The baseline's imported rows are not written again from the rows: Stage 4
    # writes the baseline's objects as received.  They are dropped before anything
    # below reads the rows (raw_entities, the named lists, the relationships).
    baseline_build: BaselineBuild | None = None
    if job["pipeline_mode"] == "enrich":
        all_entity_rows = [row for row in all_entity_rows if row["enrichment_status"] != baseline_stix.BASELINE_ONLY]
        rel_rows = [row for row in rel_rows if row["enrichment_status"] not in baseline_stix.IMPORTED]
    if baseline_row is not None:
        baseline_build = BaselineBuild(
            index=BaselineIndex.from_json(baseline_row["index_json"]),
            objects=objects_by_id(baseline_row["bundle_json"]),
            excluded=frozenset(row["baseline_stix_id"] for row in baseline_rejected),
        )

    # ── Route entities to the correct STIX path ───────────────────────────────
    #
    # build_stix_bundle accepts two inputs:
    #   raw_entities  — RawEntity objects that map to SCOs (network IoCs, hashes)
    #                   or to SDOs handled via _entity_to_sdo / explicit loops
    #                   (CVE, technique, tactic, procedure, infrastructure, …)
    #   llm_result    — named lists for malware/threat-actor/tool SDOs
    #
    # Entity types that build_stix_bundle handles via raw_entities:
    _RAW_ENTITY_TYPES: frozenset[str] = frozenset({
        # SCOs
        EntityType.IPV4.value, EntityType.IPV6.value, EntityType.DOMAIN.value,
        EntityType.URL.value, EntityType.EMAIL.value, EntityType.MD5.value,
        EntityType.SHA1.value, EntityType.SHA256.value, EntityType.SHA512.value,
        EntityType.MAC_ADDR.value,
        EntityType.ASN.value, EntityType.FILE.value, EntityType.REGISTRY_KEY.value,
        EntityType.MUTEX.value, EntityType.NETWORK_TRAFFIC.value, EntityType.COMMAND_LINE.value,
        EntityType.USER_ACCOUNT.value,
        # SDOs — stage4 handles these via _entity_to_sdo or explicit loops
        EntityType.CVE.value,
        EntityType.TECHNIQUE.value, EntityType.TACTIC.value,
        EntityType.PROCEDURE.value, EntityType.TTP.value,
        EntityType.INFRASTRUCTURE.value, EntityType.INTRUSION_SET.value,
        EntityType.LOCATION.value, EntityType.IDENTITY.value,
        EntityType.CAMPAIGN.value, EntityType.INCIDENT.value,
    })

    from pipeline.object_mentions import mentions_from_json

    raw_entities: list[RawEntity] = []
    # #1396: a malware, actor or tool reaches Stage 4 as a name only: the passages
    # an analyst selected for it go with it, by "type:lower-case name".
    chosen_mentions: dict[str, list[Mention]] = {}
    unreadable: list[str] = []

    for row in all_entity_rows:
        etype_str = row["entity_type"]
        value     = row["value"]

        if row["source"] == "manual" and (chosen := mentions_from_json(row["mentions_json"])):
            chosen_mentions.setdefault(f"{etype_str}:{value.lower()}", chosen)
        if etype_str in _RAW_ENTITY_TYPES:
            try:
                raw_entities.append(RawEntity(
                    value=value,
                    entity_type=EntityType(etype_str),
                    context=row["context"] or "",
                    confidence=row["confidence"],
                    mitre_id=row["mitre_id"],
                    source=row["source"],
                    # #966: the stored mention spans, read back as they were written.
                    mentions=mentions_from_json(
                        row["mentions_json"] if "mentions_json" in row.keys() else None),
                ))
            except ValueError as exc:     # a stored row the model no longer accepts
                unreadable.append(redact(f"{etype_str} {value!r}: {exc}".splitlines()[0]))

        # EntityType.INTRUSION_SET is already in _RAW_ENTITY_TYPES and handled
        # by _entity_to_sdo.  Type strings outside that set are not bundle objects.
    if unreadable:
        logger.warning("[finalize] job %s: %d stored entity row(s) could not be read and are "
                       "left out of the bundle, e.g. %s", job_id, len(unreadable), unreadable[0])

    # ── Load original LLM JSON for fields that have no individual entity rows ───
    # (TTPs, ioc_associations, campaign_name, targeted_sectors/countries,
    #  course_of_action are stored only as aggregate JSON, not as individual rows)
    llm_result = LLMEnrichmentResult()
    if job["llm_result_json"]:
        try:
            llm_result = LLMEnrichmentResult.model_validate_json(job["llm_result_json"])
        except ValueError as exc:
            # Techniques, IoC associations, campaign, sectors, countries and
            # remediations live only in this JSON: the bundle goes without them.
            logger.error("[finalize] job %s: the stored LLM result cannot be read (%s); "
                         "the bundle has no techniques, campaign or targets from it",
                         job_id, redact(str(exc).splitlines()[0]))
    # ADR-0052: the deny rows apply to these JSON-only fields too (targeted
    # countries and sectors, the campaign), as on the CLI's Stage 4.
    from pipeline.overrides import without_denied_listed
    llm_result, denied_names = without_denied_listed(llm_result)

    # #1198: this finalize's read of entity_overrides failed (a configured store
    # did not answer), so fail-soft made no deny row act — a bundle built now could
    # carry a name the analyst explicitly denied.  Refuse the build instead: raise
    # before anything is built, stored or exported.  The error is retryable (the
    # next read may succeed); Stage 2b flags the same failure in its report (#1128).
    from pipeline.overrides import read_failed
    if read_failed():
        logger.error("[finalize] job %s: entity_overrides could not be read for this bundle; "
                     "no bundle is built, stored or exported (a deny row may name a name in it)", job_id)
        raise OverridesUnreadable(job_id)

    # ── Build rejection filter sets from the DB ────────────────────────────────
    # Bug fix: the JSON blob bypasses accept/reject decisions made in the UI.
    # Use the rejected entity rows to filter the JSON-blob fields
    # (ttps, campaign_name, targeted_countries, targeted_sectors) so that
    # objects the reviewer explicitly rejected don't sneak back into the bundle.
    rejected_ttp_names:    set[str] = set()
    rejected_ttp_mitre:    set[str] = set()
    rejected_locations:    set[str] = set()
    rejected_identities:   set[str] = set()
    rejected_campaigns:    set[str] = set()

    for r in rejected_rows:
        et  = r["entity_type"]
        val = r["value"].lower().strip()
        mid = (r["mitre_id"] or "").lower().strip()

        if et in ("technique", "tactic", "procedure", "ttp"):
            rejected_ttp_names.add(val)
            if mid:
                rejected_ttp_mitre.add(mid)
        elif et == "location":
            rejected_locations.add(val)
        elif et == "identity":
            rejected_identities.add(val)
        elif et == "campaign":
            rejected_campaigns.add(val)

    # Filter TTPs — a TTP is excluded if its name OR MITRE ID was explicitly
    # rejected, and when no technique row that ships carries its id or name:
    # the run stores each of the LLM's techniques as a row (`_save_entities`),
    # so a row the analyst deleted must not come back from the blob (#287).
    _ttp_types = ("technique", "tactic", "procedure", "ttp")
    shipped_ttp_names = {(row["value"] or "").lower().strip()
                         for row in all_entity_rows if row["entity_type"] in _ttp_types}
    shipped_ttp_mitre = {(row["mitre_id"] or "").lower().strip()
                         for row in all_entity_rows if row["entity_type"] in _ttp_types and row["mitre_id"]}
    filtered_ttps = [
        t for t in llm_result.ttps
        if t.technique_name.lower() not in rejected_ttp_names
        and (not t.mitre_id or t.mitre_id.lower() not in rejected_ttp_mitre)
        and (t.technique_name.lower().strip() in shipped_ttp_names
             or (t.mitre_id or "").lower().strip() in shipped_ttp_mitre)
    ]

    # Filter campaign_name — excluded if the user rejected the campaign entity,
    # and if no campaign row that ships carries it: the run stores the LLM's
    # campaign as a row (`_save_entities`), so a row the analyst deleted or
    # renamed is a decision too, and the name must not come back from the
    # blob (#287).
    campaign_name = llm_result.campaign_name
    shipped_campaigns = {(row["value"] or "").lower().strip()
                         for row in all_entity_rows if row["entity_type"] == "campaign"}
    if campaign_name and (campaign_name.lower().strip() in rejected_campaigns
                          or campaign_name.lower().strip() not in shipped_campaigns):
        campaign_name = None

    # Malware, threat-actor and tool names: the stored rows, every source
    # (gazetteer, NER, LLM, analyst) minus the rejected ones — through the same
    # helper a pipeline run uses before Stage 4 (pipeline/named_entities.py).
    # It runs once campaign_name is read: a name typed several ways keeps its
    # best-ranked source's type, the analyst's accept counting as the analyst's
    # (ADR-0092).  A campaign it outranks leaves campaign_name and the raw
    # entities (the stored campaign row); the ledger records it.
    from pipeline.named_entities import stored_row_source, with_named_entities
    named = with_named_entities(
        LLMEnrichmentResult(campaign_name=campaign_name),
        ((row["entity_type"], row["value"],
          stored_row_source(row["source"], row["accepted"], row["decision_origin"]))
         for row in all_entity_rows),
        resolved_away=_stored_resolved_away(job_id, job["resolved_types_json"]),
    )
    raw_entities = [e for e in raw_entities if named.keeps(e)]
    campaign_name = named.llm_result.campaign_name

    # Filter targeted countries and sectors — excluded if entity was rejected
    filtered_countries = [
        c for c in llm_result.targeted_countries
        if c.lower().strip() not in rejected_locations
    ]
    filtered_sectors = [
        s for s in llm_result.targeted_sectors
        if s.lower().strip() not in rejected_identities
    ]

    entity_checks = llm_result.entity_checks      # `llm_result` is rebuilt from the rows below

    def _row_times(row):
        # ADR-0063 — the dates as stored.  A row written before it has only
        # start_time/stop_time: legacy dates of unknown precision, kept and
        # never re-interpreted (a stored 1 January may be a year).
        from pipeline.temporal import legacy_assertions, times_from_json
        keys = row.keys()
        times = times_from_json(row["times_json"] if "times_json" in keys else None)
        if times:
            return times
        return legacy_assertions(
            row["start_time"] if "start_time" in keys else None,
            row["stop_time"] if "stop_time" in keys else None,
        )

    from pipeline.coref import coref_chain_from_json
    db_relationships = [
        RelationshipExtracted(
            source_value=row["source_value"],
            relationship_type=row["relationship_type"],
            target_value=row["target_value"],
            confidence=row["confidence"],
            evidence_text=row["evidence_text"] if "evidence_text" in row.keys() else None,
            evidence_label=(
                row["evidence_label"]
                if "evidence_label" in row.keys() and row["evidence_label"]
                else "reported"
            ),
            times=_row_times(row),
            # ADR-0119 (#954, #1194): the stored status, re-read as the API reads it;
            # NULL (a row written before v0028, or by a PATCH-less path) gives the
            # explicit default — so an analyst's edit is not lost at finalize.
            assertion=assertion_from_json(
                row["assertion_json"] if "assertion_json" in row.keys() else None
            ),
            # #1268: the resolved coreference chain of the quote, stored as
            # coref_chain_json (migration v0033 — until the column exists the
            # key is absent and the rebuilt SRO simply carries no x_coref_chain).
            coref_chain=coref_chain_from_json(
                row["coref_chain_json"] if "coref_chain_json" in row.keys() else None
            ),
        )
        for row in rel_rows
    ]
    def _refusal_reason(row) -> str:
        # Why this row does not ship in the mode being built: rejected, held
        # for review, or — not in mode `all` — simply not read by anyone.
        if row["accepted"] == 0:
            return REJECTED_BY_ANALYST
        if row["accepted"] is None and row["held_reason"]:
            return HELD_FOR_REVIEW
        return NOT_REVIEWED

    refused_relationships = [
        RefusedRelationship(row["source_value"], row["relationship_type"], row["target_value"],
                            _refusal_reason(row))
        for row in withheld_rel_rows
    ]

    llm_result = LLMEnrichmentResult(
        # DB is the authoritative source for named SDOs — includes gazetteer,
        # CyNER, GLiNER, manual additions, and reviewer edits on top of LLM output.
        malware_families=named.llm_result.malware_families,
        threat_actors=named.llm_result.threat_actors,
        tools=named.llm_result.tools,
        # JSON-blob fields, now filtered through the reviewer's decisions:
        ttps=filtered_ttps,
        ioc_associations=llm_result.ioc_associations,
        campaign_name=campaign_name,
        targeted_sectors=filtered_sectors,
        targeted_countries=filtered_countries,
        course_of_action=llm_result.course_of_action,
        # DB relationships override everything (manual adds/edits/deletions):
        relationships=db_relationships,
    )

    original_filename = job["original_filename"]
    report_name       = re.sub(r"[^\w\-]", "_", Path(original_filename).stem)

    # Locate the uploaded file to recompute its hash (stable — file never changes):
    # the file the run read, so a URL capture hashes its .txt and not its .pdf.
    upload_matches = list(uploads_dir().glob(f"{job_id}.*"))
    _ingested = _upload_path_for(job_id)
    source_hash, source_bytes = load_file_bytes(Path(_ingested) if _ingested else None)

    # The report's publication date, recomputed from the stored source and
    # text exactly as the run computed it (ADR-0063 §4) — deterministic, so
    # nothing extra is stored.
    try:
        from pipeline.stage1_ingestion import extract_anchor
        _source = next((p for p in upload_matches if p.suffix.lower() in (".txt", ".html", ".htm")),
                       upload_matches[0] if upload_matches else None)
        document_anchor = extract_anchor(str(_source) if _source else None, report_text)
    except Exception as exc:
        logger.debug(f"[finalize] document anchor unavailable: {error_text(exc)}")
        document_anchor = None

    # The names that do not ship keep no alias (#975): the rows of this mode that are
    # rejected, held or not reviewed yet (read in the snapshot above, with the same reason
    # the relationships get), and every active deny row, whether or not the LLM returned
    # it.  A row with a null or blank value names nothing.
    from pipeline.object_aliases import DENIED, withheld_mapping
    from pipeline.overrides import denied_keys
    withheld_names = withheld_mapping(
        [(row["value"], _refusal_reason(row)) for row in withheld_entity_rows]
        + [(name, DENIED) for name, _etype in denied_keys()])

    # Stage 4 holds the generic `related-to` rows nobody decided (ADR-0146), those an
    # earlier version shipped included.
    generic = GenericReview(decided=frozenset(i for i, row in enumerate(rel_rows) if is_decided(row)))

    # Stage 4 through the same function a pipeline run uses (ADR-0059).
    from pipeline.bundle_ledger import MappingLedger
    ledger = MappingLedger()
    named.record(ledger)
    for name, etype in denied_names:   # the LLM's lists, as without_denied_listed took them out
        ledger.entity(name, etype, "dropped", reason="denied")
    # #949 — the type checks of the run, for the rows that still are what was checked.
    checked = {((row["value"] or "").strip().lower(), row["entity_type"], row["evidence_text"])
               for row in all_entity_rows}
    ledger.type_checks.extend(c.model_dump() for c in entity_checks
                              if (c.name.strip().lower(), c.entity_type, c.quote) in checked)
    policy = _load_policy()
    # The run left the types outside the scope out and an analyst's own additions are never filtered:
    # the one thing left to do here is to build no Indicator when the scope has none (ADR-0117).
    scope = _stored_extraction_scope(job["extraction_scope_json"])
    # Stage 4c may ask the model again: the one this analysis was submitted with, never another (#1450).
    choice, refused = frozen_choice(job["settings_json"])
    if refused:
        logger.warning("[finalize] this deployment no longer allows the analysis's provider: no long-distance question")
    # The figures' choice of the analysis (#1452), for the record of the rebuild; no figure is read here.
    figures, figures_refused = frozen_vision_choice(job["settings_json"])
    if figures_refused:
        logger.warning("[finalize] this deployment no longer allows the analysis's figures provider: the record of "
                       "this rebuild names the deployment's own")
    with text_choice(choice), vision_choice(figures):
        bundle = build_bundle(
            raw_entities, llm_result,
            report_name=report_name,
            report_text=report_text,
            original_filename=original_filename,
            source_hash=source_hash,
            source_bytes=source_bytes,
            policy=policy,
            tlp_level=job["tlp_level"],
            pap_level=job["pap_level"],
            cve_metadata=lookup_cves(raw_entities),
            ledger=ledger,
            document_anchor=document_anchor,
            baseline=baseline_build,
            refused_relationships=refused_relationships,
            indicators=scope is None or "indicator" in scope["types"],
            withheld_entity_names=withheld_names,
            chosen_mentions=chosen_mentions,
            generic_review=generic,
            long_distance=not refused,
            report_source=report_source_module.loads(job["source_info_json"]),
        )
    newly_held = [(row["source_value"], row["relationship_type"], row["target_value"], reason)
                  for i, reason in generic.held.items() if (row := rel_rows[i])["accepted"] == 1]
    released = [row["id"] for i, row in enumerate(rel_rows) if i in generic.shipped and _held_as_generic(row)]
    # The counts stamped on the Report describe the rows as this build leaves them.
    counts = summary["relationships"]
    counts["accepted"] += len(released) - len(newly_held)
    counts["held"] += len(newly_held) - len(released)
    bundle_json = baseline_stix.serialize_bundle(
        bundle, baseline_build.verbatim if baseline_build is not None else None)

    # ── ADR-0111: stamp the export into the bundle, then judge it ─────────────
    # The review status, the export mode and the per-state summary go on the
    # serialized bundle (Stage 4's own output is untouched).  In `reviewed_only`
    # the sweep first drops anything that would reference a missing id, and the
    # rows the mode left out are recorded in the ledger.
    ledger_dict = ledger.to_dict()
    doc = json.loads(bundle_json)
    status_map = bundle_export.status_map_from_ledger(ledger_dict, all_entity_rows, rel_rows)
    if mode == decisions.EXPORT_MODE_HUMAN_ONLY:
        bundle_export.drop_unread_objects(doc, ledger_dict, status_map)
    if mode != decisions.EXPORT_MODE_ALL:
        bundle_export.drop_dangling_refs(doc, ledger_dict)
        bundle_export.drop_empty_reports(doc, ledger_dict)
        bundle_export.record_mode_exclusions(ledger_dict, excluded_entity_rows, withheld_rel_rows)
    bundle_export.stamp_export_props(doc, mode=mode, summary=summary,
                                     status_map=status_map, ledger=ledger_dict)
    # #1848: the rebuild keeps the ids, `created` and build-time dates of the stored bundle it replaces.
    # It runs after the stamp above, so both sides carry the same stamps when objects are compared; the
    # baseline's objects as received keep their ids.  The ids move in the doc and the ledger alike.
    previous = _continuity_json(previous_bundle, job_id, "bundle")
    previous_ledger = _continuity_json(previous_ledger_json, job_id, "ledger")
    untouched = frozenset(baseline_build.verbatim) if baseline_build is not None else frozenset()
    bundle_continuity.keep_identity(doc, ledger_dict, previous, previous_ledger, untouched=untouched)
    bundle_json = json.dumps(doc, indent=4, ensure_ascii=False)
    ledger_json = json.dumps(ledger_dict)

    out_path = str(bundle_output_path(job_id, report_name))
    # The baseline's trusted objects were validated at intake: Stage 5 does not check them again.
    validation = validate_without_trusted(
        bundle_json, baseline_build.trusted if baseline_build is not None else frozenset())
    invalid = validation.status == INVALID
    verdict = (validation.status, _validation_errors_json(validation.errors))
    # The verdict travels with the bundle too (ADR-0111 option A, #930): stamped
    # on the Report after Stage 5 judged the text — an x_ property cannot change
    # a schema verdict (STIX 2.1 allows custom properties).
    doc = bundle_export.stamp_export_props(doc, mode=mode, verdict=validation.status, ledger=ledger_dict)
    # #1848: an object that says the same as the stored one keeps its stored `modified` (after the verdict stamp).
    bundle_continuity.keep_unchanged(doc, previous, untouched=untouched)
    bundle_json = json.dumps(doc, indent=4, ensure_ascii=False)

    # One statement publishes the bundle with everything that describes it, and
    # refuses it when the stored bundle was built from newer rows (equal
    # revisions: same rows, the last writer wins).  The verdict is stored with
    # the bundle it judged (like the ledger).  An invalid one never completes
    # the job, and a job that was completed no longer is: its bundle is no
    # longer served.
    kind: BuildKind = "quick" if quick else "finalize"
    try:
        # The record names the models this rebuild could use, the text's (#1450) and the figures' (#1452).
        with text_choice(choice), vision_choice(figures):
            record = build_record(policy, kind=kind, export_mode=mode,
                                  baseline_sha256=baseline_row["sha256"] if baseline_row is not None else None)
    except Exception as exc:
        # Metadata never fails a finalize (the run does the same with its run
        # config).  No git_rev: freshness falls back to the run's revision, as
        # for a row built before this record existed.
        logger.warning(f"[finalize] job {job_id}: build record not built: {error_text(exc)}")
        record = {"kind": kind, "built_at": utc_stamp(), "export_mode": mode,
                  "error": describe_error(exc)}
    build = json.dumps(record)

    if not publish:
        # The on-demand second export (GET /bundle?mode=…): built from the rows as
        # they stand, judged by Stage 5, returned — never stored, never written to
        # output/ (the job store stays authoritative).
        if _sink is not None:
            _sink.update(bundle_json=bundle_json, ledger_json=ledger_json, validation=validation.status)
        if invalid:
            raise BundleInvalidError(validation.errors)
        return bundle_json

    # The export file is staged before the transaction, in a unique temp file of
    # the final file's directory: the content (a bundle can run to 20 MB) is
    # written without holding the job's row, so a concurrent reader never waits
    # on the write.  Inside the transaction the row lock covers only the rename:
    # a published build moves the temp file into place (os.replace, atomic on the
    # same filesystem), so the file is the last bundle published; a refused build
    # or a job deleted meanwhile writes no final file, and a write that failed
    # raised before the transaction, so nothing was published.
    # The commit follows the rename: a mark tells the next process, should this one
    # fail or die between the two, to bring the file back to the stored bundle (#1508).
    lint = report_columns(job_id, bundle_json, ledger_json)
    tmp, final = stage_export(bundle_json, out_path, validation)
    mark: Path | None = None
    try:
        with _lock:
            with get_conn() as conn:
                with transaction(conn):
                    if newly_held or released:
                        _lock_undecided_relationships(conn, job_id)
                    published = conn.execute(
                        "UPDATE jobs SET bundle_json=?, bundle_ledger_json=?, bundle_validation=?, "
                        "bundle_validation_errors=?, bundle_build_json=?, "
                        "bundle_lint_json=?, bundle_lint_counts=?, "
                        "bundle_review_revision=?, "
                        "status = CASE WHEN ? THEN 'completed' WHEN ? AND status = 'completed' THEN 'for_review' "
                        "ELSE status END, updated_at=? "
                        "WHERE id=? AND (bundle_review_revision IS NULL OR bundle_review_revision <= ?) "
                        "AND review_revision = ? "
                        "AND status NOT IN ('uploaded','queued','processing')",
                        (bundle_json, ledger_json, *verdict, build, *lint, revision, not quick and not invalid, invalid,
                         now_iso(), job_id, revision, revision),
                    ).rowcount == 1
                    if published and (newly_held or released):
                        _store_generic_review(conn, job_id, newly_held, released)
                    if published and not invalid:
                        # The bundle now is what the rows build, so an earlier rebuild that failed no
                        # longer makes it stale (a running or pending one settles its own row).
                        conn.execute("UPDATE rebuild_jobs SET status='done', result='published' "
                                     "WHERE job_id=? AND status='failed'", (job_id,))
                    if published:
                        mark = mark_publication(job_id, final)
                        os.replace(tmp, final)
    except BaseException:
        if mark is not None:
            settle_now(mark)
        raise
    finally:
        Path(tmp).unlink(missing_ok=True)
    if mark is not None:
        try:
            mark.unlink(missing_ok=True)
        except OSError as exc:         # published all the same; the next sweep settles it
            logger.warning(f"[finalize] job {job_id}: export mark not removed: {one_line(redact(str(exc)))}")

    if not published:
        # Why nothing was published, read now: the job is gone (None: nothing is stored, the
        # API answers 404), a worker holds it since the rows were read (FinalizeRefused, #757).
        status = _job_status(job_id)
        if status is None:
            return None
        if status in FINALIZE_REFUSED_STATUSES:
            raise FinalizeRefused(job_id, status)
        stored = _stored_newer_build(job_id, revision, complete=not quick)
        if stored is not None:
            return stored
        if _review_moved_on(job_id, revision):
            # A decision landed while this bundle was built, so the bundle is stale and is not published
            # (#499): the finalize builds again from the rows as they stand now, a bounded number of times.
            if _rebuilds < _MAX_REBUILDS:
                return re_run_final_stages(job_id, quick=quick, mode=mode, _rebuilds=_rebuilds + 1)
            logger.warning(f"[finalize] job {job_id}: overtaken by review decisions {_MAX_REBUILDS + 1} times; "
                           "the bundle is not published, finalize again once the review settles")
            raise FinalizeOvertaken(job_id)

    if invalid:
        logger.error(f"[finalize] job {job_id}: the rebuilt bundle failed STIX schema validation "
                     f"({len(validation.errors)} error(s)); the job is not completed and the bundle "
                     "is not served")
        raise BundleInvalidError(validation.errors)

    return bundle_json


def build_export_bundle(job_id: str, mode: str) -> dict | None:
    """The other export of a job, built on demand (ADR-0111, #929).

    `mode` is the export mode to build ("all", "reviewed_only" or "human_only"), resolved
    against the job exactly as a finalize resolves it.  The bundle is built
    from the rows as they stand, stamped (review status, mode, summary,
    verdict) and judged by Stage 5 like a published one, but nothing is
    stored and no file is written: the caller serves what is returned.

    Returns {"bundle_json", "ledger_json", "validation"}, or None when the job
    does not exist.  Raises FinalizeRefused for a job a worker holds (#757)
    and BundleInvalidError when the schemas refuse the built bundle.
    """
    sink: dict = {}
    re_run_final_stages(job_id, quick=True, mode=mode, publish=False, _sink=sink)
    return sink or None
