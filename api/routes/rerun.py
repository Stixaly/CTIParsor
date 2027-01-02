"""Rerun and compare (#690 + #687): `POST /api/jobs/{id}/rerun` re-runs a report as a
CHILD job — the original stays consultable, never deleted — and
`GET /api/jobs/{a}/compare/{b}` diffs the two stored bundles by semantic identity.

A rerun copies the parent's sources (the upload file, and its baseline row in
enrich mode), keeps its `report_text`, and links itself through
`jobs.parent_job_id` (migration 29).  `run_config_overrides` is validated
against the allow-list of api/run_config_overrides.py before anything is
written: a key the allow-list refuses is a 400 naming the rejected keys — no
path, command or URL is ever accepted, and the values only ever reach the
worker subprocess's environment.  `inherit_decisions` is an explicit option
(default false): the worker re-applies the parent's review decisions to the
rows the rerun re-extracts, by semantic identity, journaling each as origin
`inherited`.

A job whose run is active (uploaded, queued, processing) is refused with 409 —
a second click while the first rerun is still queued gets the same answer, and
a job whose source file is gone is a 404.
"""
from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from api.admin_settings import freeze_for_job
from api.auth.deps import importing_user_id
from api.bundle_compare import compare_bundles
from api.db import _lock, get_conn, now_iso, transaction
from api.logging_config import get_logger, one_line
from api.paths import uploads_dir
from api.rate_limit import limiter
from api.response_models.jobs import JobComparison, RerunResult
from api.routes._common import refuse_nul_id, storable_text
from api.run_config_overrides import (
    OverridesRejected,
    allowed_override_names,
    parse_stored_overrides,
    stored_overrides_json,
    validate_run_config_overrides,
)
from api.worker import FINALIZE_REFUSED_STATUSES, _checkpoint_path, run_pipeline_async
from pipeline.orchestrator import FileCheckpoint

logger = get_logger(__name__)

router = APIRouter(prefix="/api/jobs", tags=["jobs"])

#: The longest `run_label` accepted.
_MAX_LABEL_CHARS = 200
# How long a child may stay "uploaded", between its insert and its queueing, and still count as active (#690).
_CHILD_START_GRACE = timedelta(minutes=2)


class RerunRequest(BaseModel):
    """The body of POST /api/jobs/{id}/rerun.  Everything optional; the parent
    job's own settings are kept unless overridden here."""

    run_label: str | None = Field(default=None, description="A label for this run (\"baseline v2\", …), "
                                                           "stored on the child job as run_label.")
    run_config_overrides: dict[str, Any] | None = Field(
        default=None,
        description="Per-run knobs as {env name: value}: only the allow-listed names of "
                    "api/run_config_overrides.py (all `env` entries of contract/config.json that are "
                    "analysis knobs — never a path, command, URL or credential); 400 naming the "
                    "rejected keys otherwise.  Applied to the worker subprocess's environment only.")
    inherit_decisions: bool = Field(
        default=False,
        description="Re-apply the parent job's review decisions to this run's rows (matched by semantic "
                    "identity, journaled as origin `inherited`).  Default false — never silent.")
    only_failed_passages: bool = Field(
        default=False,
        description="Ask the model again only for the passages it failed to read, with the parent's overrides and "
                    "decisions (ADR-0160).  400 with run_config_overrides; 409 when the parent kept no answers.  "
                    "The run fails, and asks nothing, when the settings in force or the text are not the parent's.")


def _require_uuid(job_id: str, *, what: str = "Job") -> str:
    """`job_id` as a UUID the server generated, or 404: ids name files, so a
    malformed one is the same answer as an unknown one (#386)."""
    refuse_nul_id(job_id)
    try:
        return str(UUID(job_id))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(404, f"{what} not found") from None


def _copy_source_files(parent_id: str, child_id: str) -> list[Path]:
    """Link (else copy) every upload of the parent job under the child's id, and
    its capture metadata if it has one.  Returns the paths created, for the
    caller's cleanup on a failure.  Raises 404 when the parent has no source
    file anymore."""
    uploads = uploads_dir()
    sources = sorted(p for p in uploads.glob(f"{parent_id}.*") if p.suffix.lower() != ".part")
    if not sources:
        raise HTTPException(404, "Job not found — its source file is gone, so it cannot be re-run")
    created: list[Path] = []
    try:
        for src in sources:
            dest = uploads / f"{child_id}{src.suffix}"
            try:
                os.link(src, dest)                      # same directory: no second copy of a 50 MB report
            except OSError:
                shutil.copy2(src, dest)
            created.append(dest)
        meta = uploads / "meta" / f"{parent_id}.json"
        if meta.exists():
            meta_dest = uploads / "meta" / f"{child_id}.json"
            try:
                os.link(meta, meta_dest)
            except OSError:
                shutil.copy2(meta, meta_dest)
            created.append(meta_dest)
    except OSError as exc:
        for path in created:
            path.unlink(missing_ok=True)
        raise HTTPException(500, "Could not copy the job's source for the rerun") from exc
    return created


def _answers_of(parent_id: str) -> Path:
    """The answers the parent kept for its failed passages (ADR-0160), or 409 when it kept none."""
    path = FileCheckpoint(_checkpoint_path(parent_id), parent_id).answers_path
    if not path.exists():
        raise HTTPException(409, "This report kept no answers for its failed passages (it was run before they were "
                                 "kept, its run stopped before the end, or no passage failed): re-run the whole report "
                                 "instead, or, if this report is itself a re-run, ask from the report it re-runs")
    return path


def _write_child_checkpoint(answers: Path, child_id: str) -> Path:
    """The child's Stage 3 checkpoint: the parent's answers under the child's id, marked `only_missing` (ADR-0160).
    Written before the child is queued; the caller removes it with the other files on a failure."""
    try:
        data = json.loads(answers.read_text(encoding="utf-8"))
    except (OSError, ValueError):       # OSError: the report was deleted or cancelled meanwhile
        data = None
    if not isinstance(data, dict):
        raise HTTPException(409, "The answers kept for this report cannot be read: re-run the whole report instead")
    data = {**data, "only_missing": True, "job_id": child_id}
    path = _checkpoint_path(child_id)
    tmp = path.with_suffix(".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise HTTPException(500, "Could not copy the answers of the report for the rerun") from exc
    return path


def _parent_overrides(parent) -> dict[str, str]:
    """The parent's overrides, as its partial re-run runs them (ADR-0160): checked again, 409 if one is refused."""
    try:
        return validate_run_config_overrides(parse_stored_overrides(parent["run_config_overrides_json"]))
    except ValueError as exc:       # OverridesRejected is one; so is a stored value that is not JSON
        raise HTTPException(409, "The parent's run_config_overrides are refused now (not in the allow-list): "
                                 "re-run the whole report instead") from exc


def _discard_child(conn, child_id: str, files: list[Path]) -> None:
    """Roll a failed rerun back: the child's rows and its copied files go, the parent stays."""
    with transaction(conn):
        # The queue may already have written the child's events (a refused queue writes `done`):
        # progress_events has no foreign key, so they are deleted here, as _delete_job does (#1575).
        conn.execute("DELETE FROM progress_events WHERE job_id=?", (child_id,))
        conn.execute("DELETE FROM job_baselines WHERE job_id=?", (child_id,))
        conn.execute("DELETE FROM jobs WHERE id=?", (child_id,))
    for path in files:
        path.unlink(missing_ok=True)


@router.post("/{job_id}/rerun", response_model=RerunResult, response_model_exclude_unset=True,
             responses={
                 400: {"description": "`run_config_overrides` holds a key the allow-list refuses, or a value "
                                      "that is not a clean scalar: `detail` is {\"rejected_keys\": [...], "
                                      "\"allowed_keys\": [...], \"reason\": ...}.  Also a `run_label` that "
                                      "PostgreSQL cannot store, or `only_failed_passages` given with "
                                      "`run_config_overrides`."},
                 404: {"description": "No such job, an id that is not a UUID, or its source file is gone."},
                 409: {"description": "The job is uploaded, queued or processing — its run is active; wait for "
                                      "it to finish before rerunning it.  With `only_failed_passages`: the job kept "
                                      "no answers for its failed passages (ADR-0160), or the overrides it ran with "
                                      "are refused today: re-run the whole report instead."},
                 503: {"description": "The processing queue is full, or the child job could not be started: "
                                      "the child job and its files were discarded, the parent is untouched (#1115)."},
             })
@limiter.limit("10/minute")
def rerun_job(request: Request, job_id: str, body: RerunRequest):
    """Re-run a job as a child job (#690): same sources, same markings, new row linked by
    `parent_job_id`; the parent is untouched and stays consultable.  Answers 202 with the
    child's id — the run itself is the worker's, as for an upload."""
    parent_id = _require_uuid(job_id)
    if body.only_failed_passages and body.run_config_overrides is not None:
        raise HTTPException(400, "only_failed_passages runs the parent's configuration: run_config_overrides cannot "
                                 "be given with it")
    inherit_decisions = body.inherit_decisions or body.only_failed_passages

    # Validated before anything is read or written: no override key outside the
    # allow-list ever reaches the database, let alone a process environment.
    try:
        overrides = validate_run_config_overrides(body.run_config_overrides or {})
    except OverridesRejected as exc:
        raise HTTPException(400, {
            "rejected_keys": exc.rejected,
            "allowed_keys": allowed_override_names(),
            "reason": exc.reason or "a key is not in the run_config_overrides allow-list",
        }) from exc

    label = body.run_label
    if label is not None:
        label = label.strip() or None
        if label is not None:
            if len(label) > _MAX_LABEL_CHARS:
                raise HTTPException(400, f"run_label is longer than {_MAX_LABEL_CHARS} characters")
            try:
                storable_text(label)
            except ValueError as exc:
                raise HTTPException(400, f"run_label cannot be stored: {exc}") from None

    with _lock:
        with get_conn() as conn:
            parent = conn.execute("SELECT * FROM jobs WHERE id=?", (parent_id,)).fetchone()
            if not parent:
                raise HTTPException(404, "Job not found")
            if parent["status"] in FINALIZE_REFUSED_STATUSES:
                raise HTTPException(409, f"Cannot rerun a job that is {parent['status']!r}: its run is still "
                                         "active — wait for it to finish")
            answers = None
            if body.only_failed_passages:
                # ADR-0160: the child runs the parent's configuration, and asks only for the passages the parent missed.
                answers = _answers_of(parent_id)
                overrides = _parent_overrides(parent)
            child_id = str(uuid4())
            while conn.execute("SELECT 1 FROM jobs WHERE id=?", (child_id,)).fetchone():
                child_id = str(uuid4())
            files = _copy_source_files(parent_id, child_id)
            if answers is not None:
                try:
                    files.append(_write_child_checkpoint(answers, child_id))
                except HTTPException:
                    for path in files:
                        path.unlink(missing_ok=True)
                    raise
            ts = now_iso()
            try:
                with transaction(conn):
                    # The status is re-read in the same transaction the child is
                    # written in: a worker claiming the parent in between rolls
                    # the insert back with the 409.
                    # The row lock holds until the child is committed (#690): a second
                    # request, in this process or another, waits here and then sees it.
                    again = conn.execute("SELECT status FROM jobs WHERE id=? FOR UPDATE", (parent_id,)).fetchone()
                    if again is None:
                        raise HTTPException(404, "Job not found")
                    if again["status"] in FINALIZE_REFUSED_STATUSES:
                        raise HTTPException(409, f"Cannot rerun a job that is {again['status']!r}: its run is "
                                                 "still active — wait for it to finish")
                    # A child still "uploaded" is only being started: no worker takes that status, so an
                    # old one never runs (its start failed) and must not refuse every later rerun.
                    starting_since = (datetime.now(timezone.utc) - _CHILD_START_GRACE).isoformat()
                    active = conn.execute(
                        "SELECT id, status FROM jobs WHERE parent_job_id=? "
                        f"AND status IN ({','.join('?' * len(FINALIZE_REFUSED_STATUSES))}) "
                        "AND (status <> 'uploaded' OR created_at >= ?) LIMIT 1",
                        (parent_id, *FINALIZE_REFUSED_STATUSES, starting_since),
                    ).fetchone()
                    if active is not None:
                        raise HTTPException(409, f"This job already has a rerun that is {active['status']!r} "
                                                 f"(job {active['id']}) — wait for it to finish")
                    # The child takes the administrable settings' active revision as it is now (#1447), not the
                    # parent's: its run reads the settings in force when it was asked for.
                    settings_revision, settings_json = freeze_for_job(conn)
                    conn.execute(
                        "INSERT INTO jobs (id, original_filename, status, report_text, tlp_level, pap_level, "
                        "pipeline_mode, imported_by, extraction_scope_json, source_sha256, parent_job_id, run_label, "
                        "run_config_overrides_json, inherit_decisions, settings_revision, settings_json, "
                        "source_info_json, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (child_id, parent["original_filename"], "uploaded", parent["report_text"],
                         parent["tlp_level"], parent["pap_level"], parent["pipeline_mode"],
                         importing_user_id(request) or parent["imported_by"],
                         parent["extraction_scope_json"], parent["source_sha256"], parent_id, label,
                         stored_overrides_json(overrides) if overrides else None,
                         1 if inherit_decisions else 0, settings_revision, settings_json,
                         parent["source_info_json"], ts, ts),
                    )
                    if parent["pipeline_mode"] == "enrich":
                        # The rerun enriches against the same baseline (ADR-0090).
                        base = conn.execute(
                            "SELECT sha256, size_bytes, report_id, bundle_json, index_json, intake_json, validated "
                            "FROM job_baselines WHERE job_id=?", (parent_id,)).fetchone()
                        if base is not None:
                            conn.execute(
                                "INSERT INTO job_baselines (job_id, sha256, size_bytes, report_id, bundle_json, "
                                "index_json, intake_json, validated, created_at, updated_at) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (child_id, base["sha256"], base["size_bytes"], base["report_id"],
                                 base["bundle_json"], base["index_json"], base["intake_json"], base["validated"],
                                 ts, ts),
                            )
            except HTTPException:
                for path in files:
                    path.unlink(missing_ok=True)
                raise
            except Exception:
                _discard_child(conn, child_id, files)
                raise

    from api.worker import _upload_path_for
    file_path = _upload_path_for(child_id)
    try:
        outcome = run_pipeline_async(child_id, file_path or str(files[0]), parent["original_filename"])
    except Exception as exc:
        # The same contract as start_job (api/routes/_common.py): a child the queue
        # already holds will run, so it is answered normally; one that never reached
        # the queue is discarded with its files and the answer is 503 — never a 500
        # leaving the child "uploaded" forever with orphan files on disk (#1115).
        # Never str(exc): a PostgreSQL DETAIL quotes the row it refused — report
        # content included — and a multi-line message would forge log lines.
        logger.error("[rerun] could not start child job %s of %s: %s (SQLSTATE %s)",
                     one_line(child_id), one_line(parent_id), type(exc).__name__,
                     getattr(exc, "sqlstate", None))
        try:
            with get_conn() as conn:
                row = conn.execute("SELECT status FROM jobs WHERE id=?", (child_id,)).fetchone()
            if row is not None and row["status"] in ("queued", "processing"):
                logger.error("[rerun] job %s is %s although its start raised: %s (SQLSTATE %s)",
                             one_line(child_id), row["status"], type(exc).__name__,
                             getattr(exc, "sqlstate", None))
                outcome = "queued" if row["status"] == "queued" else "started"
            else:
                with _lock:
                    with get_conn() as conn:
                        _discard_child(conn, child_id, files)
                raise HTTPException(503, "The rerun could not be started — try again in a few minutes.") from exc
        except HTTPException:
            raise
        except Exception as db_exc:
            # The start failed BECAUSE the database is unreachable (lost
            # connection, ...): this re-read raises too, so the child's rows
            # cannot be rolled back now — but its files must not stay on disk,
            # and the answer stays 503, never a bare 500 (#1199).  Never
            # str(db_exc): same DETAIL/multi-line hazard as above.
            logger.error("[rerun] could not re-read child job %s of %s after the failed start: %s (SQLSTATE %s)",
                         one_line(child_id), one_line(parent_id), type(db_exc).__name__,
                         getattr(db_exc, "sqlstate", None))
            for path in files:
                path.unlink(missing_ok=True)
            raise HTTPException(503, "The rerun could not be started — try again in a few minutes.") from exc
    if outcome == "rejected":
        # The queue is full: the child never runs, so its row and files go (#439).
        with _lock:
            with get_conn() as conn:
                _discard_child(conn, child_id, files)
        raise HTTPException(503, "The processing queue is full — try again in a few minutes.")

    logger.info("[rerun] job %s rerun as %s (label=%s, inherit_decisions=%s, overrides=%s)",
                one_line(parent_id), one_line(child_id), one_line(label), one_line(inherit_decisions),
                ",".join(sorted(overrides)) or "none")
    status = "queued" if outcome == "queued" else "processing"
    return JSONResponse(status_code=202, content={
        "job_id": child_id,
        "parent_job_id": parent_id,
        "run_label": label,
        "status": status,
        "inherit_decisions": bool(inherit_decisions),
        "overrides": sorted(overrides),
    })


def _stored_errors(raw: str | None) -> list[str]:
    try:
        return json.loads(raw or "[]")
    except ValueError:
        return []


def _job_bundle(conn, job_id: str) -> dict:
    """The job's stored bundle, parsed.  404 when the job does not exist, 409 with
    the reason when it has no bundle, one the STIX schemas refused, or a corrupt
    one — a comparison of an invalid bundle would diff its errors, not its content."""
    row = conn.execute(
        "SELECT bundle_json, bundle_validation, bundle_validation_errors FROM jobs WHERE id=?", (job_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "Job not found")
    if not row["bundle_json"]:
        raise HTTPException(409, {"reason": f"job {job_id} has no bundle yet — run it (or finalize it) first"})
    if row["bundle_validation"] == "invalid":
        raise HTTPException(409, {"reason": f"job {job_id}'s stored bundle was refused by the STIX 2.1 schemas",
                                  "errors": _stored_errors(row["bundle_validation_errors"])})
    try:
        bundle = json.loads(row["bundle_json"])
    except ValueError as exc:
        raise HTTPException(409, {"reason": f"job {job_id}'s stored bundle JSON is corrupted"}) from exc
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise HTTPException(409, {"reason": f"job {job_id}'s stored bundle is not a STIX bundle"})
    return bundle


@router.get("/{job_id}/compare/{other_job_id}", response_model=JobComparison, response_model_exclude_unset=True,
            responses={
                404: {"description": "No such job, or an id that is not a UUID."},
                409: {"description": "Either job has no bundle, one the STIX schemas refused, or a corrupt "
                                     "one: `detail` is {\"reason\": ..., \"errors\": [...]?}."},
            })
@limiter.limit("20/minute")
def compare_jobs(request: Request, job_id: str, other_job_id: str):
    """The directed diff of two jobs' stored bundles, A → B (#687): objects are matched by
    semantic identity — type plus normalized values, references resolved — never by technical
    STIX id.  The answer is JSON; the values it carries come from report content, so the
    frontend renders them as text.  409 with the reason when either bundle is absent or
    invalid; 404 when either job does not exist."""
    id_a = _require_uuid(job_id)
    id_b = _require_uuid(other_job_id, what="Other job")
    with get_conn() as conn:
        row_a = conn.execute(
            "SELECT id, status, run_label, bundle_validation FROM jobs WHERE id=?", (id_a,)).fetchone()
        row_b = conn.execute(
            "SELECT id, status, run_label, bundle_validation FROM jobs WHERE id=?", (id_b,)).fetchone()
        if not row_a:
            raise HTTPException(404, "Job not found")
        if not row_b:
            raise HTTPException(404, "Other job not found")
        bundle_a = _job_bundle(conn, id_a)
        bundle_b = _job_bundle(conn, id_b)
    try:
        diff = compare_bundles(bundle_a, bundle_b)
    except ValueError as exc:
        raise HTTPException(409, {"reason": str(exc)}) from exc
    return {
        "job_a": {"id": row_a["id"], "run_label": row_a["run_label"], "status": row_a["status"],
                  "bundle_validation": row_a["bundle_validation"]},
        "job_b": {"id": row_b["id"], "run_label": row_b["run_label"], "status": row_b["status"],
                  "bundle_validation": row_b["bundle_validation"]},
        **diff,
    }
