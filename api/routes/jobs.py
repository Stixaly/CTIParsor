"""Job routes under /api/jobs: list, read, baseline, status change, finalize, delete, and the source, bundle and
bundle-ledger routes of a job."""
import base64
import hashlib
import io
import json
import mimetypes
import os
import re
import threading
import zipfile
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, field_validator

from api import export_signing
from api.auth.deps import current_user
from api.auth.store import User
from api.baseline_store import EXCLUDED_LISTED
from api.bundle_lint_store import stored_report
from api.db import EVENT_DONE, EVENT_STAGE, _insert_progress_event, _lock, get_conn, now_iso, transaction
from api.logging_config import error_text, get_logger, one_line
from api.paths import output_dir, uploads_dir
from api.rate_limit import limiter
from api.response_models.jobs import (
    BundleLedger,
    BundleLint,
    BundleMeta,
    BundleStatus,
    CancelResult,
    DeleteResult,
    FinalizeAccepted,
    FinalizeResult,
    JobDetail,
    JobFunnel,
    JobPriority,
    JobSummary,
    PriorityResult,
    ReportSource,
    StatusResult,
    UnlinkedMalware,
)
from api.routes._common import if_none_match_matches, refuse_nul_id, require_job, storable_text, stored_extraction_scope
from api.worker import (
    FINALIZE_REFUSED_STATUSES,
    BundleInvalidError,
    FinalizeOvertaken,
    FinalizeRefused,
    build_export_bundle,
    re_run_final_stages,
)
from pipeline import attack_data, bundle_export, mitre_db, queue_priority, report_source
from pipeline.bundle_lint import LintResult, lint_bundle
from pipeline.decisions import REVIEW_EXPORT_MODES as EXPORT_MODES
from pipeline.env_flags import env_int
from pipeline.navigator_layer import DOMAIN_CHAINS, build_layer
from pipeline.orchestrator import STAGE_LABELS
from pipeline.summary import (
    collect_summary,
    render_html,
    render_markdown,
    summary_filename,
    summary_filename_ascii,
)
from pipeline.unlinked import unlinked_malware

logger = get_logger(__name__)

# Age (in days) past which a job's DB row and files are swept automatically.
# 0 (default) disables the sweep entirely -- the previous behaviour, where only
# an explicit DELETE removes a job. Uploaded reports and STIX bundles otherwise
# accumulate on disk forever: nothing before this purged them, so an analyst
# who never clicks delete slowly fills the disk.
JOB_RETENTION_DAYS = env_int("JOB_RETENTION_DAYS", default=0)

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


def _report_name(original_filename: str) -> str:
    """The report name a job's original filename maps to (the bundle files' prefix)."""
    return re.sub(r"[^\w\-]", "_", Path(original_filename).stem)


def _job_bundle_json(job_id: str) -> str | None:
    """The bundle this job last published (`jobs.bundle_json`), or None when the
    store cannot say (no row, a store error).  Never raises."""
    try:
        with get_conn() as conn:
            row = conn.execute("SELECT bundle_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    except Exception as exc:
        logger.error(f"[cleanup] could not read the bundle of job {one_line(job_id)}: "
                     f"{error_text(exc)}")
        return None
    return row["bundle_json"] if row is not None else None


def _read_legacy_bundle(path: Path) -> str | None:
    """The content of a legacy bundle file, or None when it is missing or cannot
    be read: an unreadable file is never attributed to any job."""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, RecursionError):
        return None


def _legacy_bundle_claimed_by_another_job(report_name: str, job_id: str, content: str) -> bool:
    """Whether a legacy bundle file with this `content` is another same-report-name
    job's.  A worker publishes a job's bundle by storing the very string in
    `jobs.bundle_json` and writing it to the export file, so a stored bundle equal
    to the file's content names the job that wrote it (#1219).  A store that
    cannot answer counts as claimed, so the file stays.  Never raises."""
    try:
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT id, original_filename, bundle_json FROM jobs "
                "WHERE id <> ? AND bundle_json IS NOT NULL",
                (job_id,),
            ).fetchall()
    except Exception as exc:
        logger.error(f"[cleanup] could not read the other jobs' bundles: "
                     f"{error_text(exc)}")
        return True
    for row in rows:
        if _report_name(row["original_filename"] or "") == report_name and row["bundle_json"] == content:
            return True
    return False


def _legacy_bundle_attached(path: Path, *, job_id: str, report_name: str, bundle_json: str | None) -> bool:
    """Whether the legacy (not job-scoped) bundle file at `path` belongs to this job.

    The legacy names carry no job id, so only the content attaches one (#1219): the
    file is this job's when its content is exactly the job's stored `bundle_json`
    and no other job with the same report name stores that same bundle.  Any other
    file stays on disk, and the log says so: nothing says it is this job's."""
    content = _read_legacy_bundle(path)
    if (content is not None and content == bundle_json
            and not _legacy_bundle_claimed_by_another_job(report_name, job_id, content)):
        return True
    if os.path.lexists(path):
        logger.warning("[cleanup] job %s: the legacy bundle file %s is kept: it cannot be attributed to this "
                       "job alone", one_line(job_id), one_line(path.name))
    return False


def _job_file_paths(job_id: str, original_filename: str) -> list[Path]:
    """The files that exist for one job, as canonical paths (#724).

    The names are the ones the worker writes:
      • uploads/{job_id}.*                              — original uploaded document
      • uploads/meta/{job_id}.json                       — a URL capture's publication metadata (ADR-0063)
      • output/{report_name}_{job_id}_bundle.json         — valid STIX bundle
      • output/{report_name}_{job_id}_bundle_invalid.json — bundle written when validation fails
      • output/{report_name}_bundle.json and _bundle_invalid.json — legacy names of older builds,
        not job-scoped: they collided across same-filename jobs, so one is removed only when its
        content is exactly this job's stored bundle_json and no other same-named job stores the
        same one; otherwise it stays on disk (#1219)
      • output/{job_id}_stage3.ckpt.json                  — LLM checkpoint (deleted on clean finish,
                                                            kept on crash — clean it up now)
      • output/{job_id}_stage3.ckpt.tmp                   — atomic-rename temp file if crash mid-save

    A path is kept only if it resolves directly inside the uploads, uploads/meta or output
    directory and is a file (or a link to one).  Nothing is removed here.
    """
    from api.worker import bundle_output_path

    uploads, output = uploads_dir().resolve(), output_dir().resolve()
    report_name = _report_name(original_filename)
    bundle = bundle_output_path(job_id, report_name)
    bundle_json = _job_bundle_json(job_id)
    legacy = [
        path for path in (output / f"{report_name}_bundle.json",
                          output / f"{report_name}_bundle_invalid.json")
        if _legacy_bundle_attached(path, job_id=job_id, report_name=report_name, bundle_json=bundle_json)
    ]
    candidates = [
        *uploads.glob(f"{job_id}.*"),
        uploads / "meta" / f"{job_id}.json",
        bundle,
        bundle.with_stem(bundle.stem + "_invalid"),
        *legacy,
        output / f"{job_id}_stage3.ckpt.json",
        output / f"{job_id}_stage3.ckpt.tmp",
    ]
    allowed = {uploads, uploads / "meta", output}
    found: list[Path] = []
    for candidate in candidates:
        path = candidate.resolve()
        if path.parent in allowed and os.path.lexists(path) and not path.is_dir() and path not in found:
            found.append(path)
    return found


def _record_file_cleanups(conn, job_id: str, paths: list[Path]) -> None:
    """Write the intent to remove `paths` for `job_id`.  The caller's transaction commits or rolls it back
    together with the job's rows (#724)."""
    now = now_iso()
    for path in paths:
        conn.execute(
            "INSERT INTO job_file_cleanups (job_id, path, created_at, updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT (job_id, path) DO NOTHING",
            (job_id, str(path), now, now),
        )


def _in_job_directory(path: Path) -> bool:
    """Whether `path`, resolved, sits directly in the uploads, uploads/meta or output directory."""
    uploads, output = uploads_dir().resolve(), output_dir().resolve()
    return path.resolve().parent in {uploads, uploads / "meta", output}


def _run_file_cleanups(job_id: str | None = None) -> None:
    """Try once to remove each recorded file, of one job or of every job (#724).

    A file already gone counts as removed, and its row is deleted.  A failed unlink adds an attempt
    and its error to the row, and the row stays for the next pass.  A row whose path is outside the
    job directories is dropped without touching the file.  Each step is logged with the tag [cleanup].
    Never raises: a store or filesystem error stops the pass and is logged.
    """
    try:
        with get_conn() as conn:
            if job_id is None:
                rows = conn.execute(
                    "SELECT id, job_id, path, attempts FROM job_file_cleanups ORDER BY id").fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, job_id, path, attempts FROM job_file_cleanups WHERE job_id=? ORDER BY id",
                    (job_id,)).fetchall()
        for row in rows:
            path = Path(row["path"])
            if not _in_job_directory(path):
                logger.error(f"[cleanup] {path} is outside the job directories; the record is dropped, "
                             "the file is not removed")
                with get_conn() as conn:
                    conn.execute("DELETE FROM job_file_cleanups WHERE id=?", (row["id"],))
                continue
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                logger.error(f"[cleanup] could not remove {path} of job {row['job_id']} "
                             f"(attempt {row['attempts'] + 1}): {exc}")
                with get_conn() as conn:
                    conn.execute(
                        "UPDATE job_file_cleanups SET attempts=attempts+1, last_error=?, updated_at=? WHERE id=?",
                        (str(exc)[:500], now_iso(), row["id"]),
                    )
                continue
            with get_conn() as conn:
                conn.execute("DELETE FROM job_file_cleanups WHERE id=?", (row["id"],))
    except Exception as exc:
        logger.error(f"[cleanup] pass stopped: {error_text(exc)}")


def _pending_file_count(job_id: str | None = None) -> int:
    """How many recorded files still wait to be removed, of one job or of every job."""
    with get_conn() as conn:
        if job_id is None:
            row = conn.execute("SELECT COUNT(*) FROM job_file_cleanups").fetchone()
        else:
            row = conn.execute("SELECT COUNT(*) FROM job_file_cleanups WHERE job_id=?", (job_id,)).fetchone()
    return int(row[0])


def retry_pending_cleanups() -> int:
    """Retry every recorded file of every deleted job once, and return how many still wait (#724).

    Called at API start-up, at each retention sweep (also when retention is off) and, for one job, by a
    DELETE of that job's id.  Never raises.
    """
    _run_file_cleanups(None)
    try:
        remaining = _pending_file_count()
    except Exception as exc:
        logger.error(f"[cleanup] could not count pending file cleanups: "
                     f"{error_text(exc)}")
        return 0
    if remaining:
        logger.warning(f"[cleanup] {remaining} file(s) of deleted jobs are still on disk; "
                       "the next pass retries them (table job_file_cleanups)")
    return remaining


def _delete_job_files(job_id: str, original_filename: str) -> None:
    """Remove the files of one job now, through the same intent records as a DELETE (#724)."""
    files = _job_file_paths(job_id, original_filename)
    with get_conn() as conn:
        with transaction(conn):
            _record_file_cleanups(conn, job_id, files)
    _run_file_cleanups(job_id)


class StatusPatch(BaseModel):
    status: str


class PriorityChange(BaseModel):
    """The body of PUT /api/jobs/{id}/priority."""

    priority: JobPriority


class ReportSourceChange(BaseModel):
    """The body of PUT /api/jobs/{id}/source-info (#978).  The three values replace the stored ones; an empty
    value clears it.  A refused value is a 422."""

    publisher: str | None = None
    url: str | None = None
    reliability: str | None = None

    @field_validator("publisher")
    @classmethod
    def _publisher_fits(cls, value: str | None) -> str | None:
        return report_source.clean_publisher(value)

    @field_validator("url")
    @classmethod
    def _url_fits(cls, value: str | None) -> str | None:
        return report_source.clean_url(value)

    @field_validator("reliability")
    @classmethod
    def _reliability_fits(cls, value: str | None) -> str | None:
        return report_source.clean_reliability(value)


# One code for "Stage 5's schemas refused this bundle", on every route that
# serves or completes it.  Not 422: FastAPI declares that one with a list
# `detail` (HTTPValidationError), and ours is an object.
_BUNDLE_REFUSED: dict[int | str, dict[str, Any]] = {409: {
    "description": "Stage 5's STIX 2.1 schemas refused the bundle; "
                   "`detail` is {\"validation\": \"invalid\", \"errors\": [...]}.",
}}


def _bundle_refused(errors: list[str]) -> HTTPException:
    return HTTPException(409, detail={"validation": "invalid", "errors": errors})


# DELETE and PATCH refuse a job a worker is running, whatever its lease (#385): a
# status change would take the job out of the heartbeat's reach.
_PROCESSING_DETAIL = "job is currently processing — stop it or wait for it to finish"

# The 409 of a status change while a rebuild will set the status itself (#1879).
_REBUILDING_DETAIL = "Cannot change the status while the bundle is being rebuilt: wait until the rebuild has finished"
# A full rebuild (quick = 0) that is pending or running ends by completing the job, so a status change waits
# for it; a quick one never completes the job, and does not hold it back.
_FULL_REBUILD_WAITS = ("EXISTS (SELECT 1 FROM rebuild_jobs r WHERE r.job_id = jobs.id "
                       "AND r.status IN ('pending','running') AND r.quick = 0)")


def _stored_errors(raw: str | None) -> list[str]:
    """`jobs.bundle_validation_errors` (a JSON list, already cut short by the worker)."""
    try:
        return json.loads(raw or "[]")
    except ValueError:
        return []


_JOB_SUMMARY_COLUMNS = ("SELECT id, original_filename, status, tlp_level, pap_level, pipeline_mode, "
                        "extraction_scope_json, created_at, updated_at, imported_by, priority FROM jobs")
_CURSOR_MALFORMED = "malformed cursor"


def _extraction_scope(raw: str | None) -> dict | None:
    """The scope stored with the job (`start_job` writes it); None for every type, and for a value that
    does not parse: a listing is never a 500."""
    try:
        return stored_extraction_scope(raw)
    except ValueError:
        return None


def _counts_by_job(conn, job_ids: list[str]) -> dict[str, dict[str, int]]:
    """The entity/relationship row counts of each given job, one grouped COUNT per table restricted to
    those ids (#1272): GET /api/jobs reports the same counts as GET /api/jobs/{id}, without one query
    per job.  A job with no rows is simply absent here and reports 0."""
    if not job_ids:
        return {}
    placeholders = ",".join("?" * len(job_ids))
    counts: dict[str, dict[str, int]] = {}
    for table, field in (("entities", "entity_count"), ("relationships", "relationship_count")):
        for row in conn.execute(
            f"SELECT job_id, COUNT(*) AS n FROM {table} WHERE job_id IN ({placeholders}) GROUP BY job_id",
            tuple(job_ids),
        ).fetchall():
            counts.setdefault(row["job_id"], {})[field] = row["n"]
    return counts


def _summary(row, user: User | None, counts: dict | None = None) -> dict:
    imported_by = row["imported_by"]
    counts = counts or {}
    return {
        "id": row["id"],
        "original_filename": row["original_filename"],
        "status": row["status"],
        "tlp_level": row["tlp_level"],
        "pap_level": row["pap_level"],
        "pipeline_mode": row["pipeline_mode"],
        "extraction_scope": _extraction_scope(row["extraction_scope_json"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "priority": queue_priority.LABELS[row["priority"]],
        # #1273: who imported the report, and whether THIS user may delete it (the
        # same verdict DELETE /api/jobs/{id} enforces, `may_delete` below), so the
        # dashboard can show its Delete button only where it would not 403.  With
        # AUTH_MODE=off there is no user and every write is allowed, as elsewhere.
        "imported_by": imported_by,
        "can_delete": user is None or may_delete(user, imported_by),
        # Additive fields (#1272), same values as GET /api/jobs/{id}; 0 until the job has rows.
        "entity_count": counts.get("entity_count", 0),
        "relationship_count": counts.get("relationship_count", 0),
    }


def _encode_cursor(created_at: str, job_id: str) -> str:
    """The opaque `cursor` of a page: the (created_at, id) of its last job, base64url of JSON."""
    raw = json.dumps([created_at, job_id], separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> tuple[str, str]:
    """(created_at, id) of a `cursor`; 400 when it is not one this endpoint wrote."""
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        value = json.loads(base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True))
    except (ValueError, TypeError):
        raise HTTPException(400, _CURSOR_MALFORMED) from None
    if not (isinstance(value, list) and len(value) == 2 and all(isinstance(v, str) for v in value)):
        raise HTTPException(400, _CURSOR_MALFORMED)
    # A NUL or a lone surrogate cannot reach the WHERE clause: PostgreSQL would fail with a 500 (#618).
    for v in value:
        try:
            storable_text(v)
        except ValueError:
            raise HTTPException(400, _CURSOR_MALFORMED) from None
    return value[0], value[1]


@router.get("", response_model=list[JobSummary], response_model_exclude_unset=True)
def list_jobs(
    response: Response,
    limit: int | None = Query(None, ge=1, le=500, description="Most jobs in this page (1-500)."),
    cursor: str | None = Query(None, description="The X-Next-Cursor of the previous page."),
    user: User | None = Depends(current_user),
):
    """Every job, newest first.  Without `limit`, the first page of 500 — the same ceiling as the
    explicit `limit` (#1233).  A page holds at most `limit` jobs, ordered by created_at DESC then id
    DESC; when more jobs follow, the response header X-Next-Cursor holds the cursor of the next page
    (keyset pagination, no OFFSET).  Every entry also carries entity_count and relationship_count,
    the same values GET /api/jobs/{id} returns (#1272).

    Each entry also carries `imported_by` and `can_delete` (#1273): the delete verdict for the
    signed-in user, so a client never offers a Delete the server would refuse."""
    if limit is None:
        if cursor is not None:
            raise HTTPException(400, "cursor needs limit")
        limit = 500      # #1233: no `limit` no longer loads every row — the default page, like `le=500`

    sql = _JOB_SUMMARY_COLUMNS
    params: list[Any] = []
    if cursor is not None:
        created_at, last_id = _decode_cursor(cursor)
        sql += " WHERE (created_at < ? OR (created_at = ? AND id < ?))"
        params += [created_at, created_at, last_id]
    # One row more than the page: its presence says whether another page follows.
    sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
    params.append(limit + 1)
    with get_conn() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
        page = rows[:limit]
        # Counts of the page's jobs only — not of the extra row fetched to detect the next page.
        counts = _counts_by_job(conn, [row["id"] for row in page])
    if len(rows) > limit:
        last = page[-1]
        response.headers["X-Next-Cursor"] = _encode_cursor(last["created_at"], last["id"])
    return [_summary(row, user, counts.get(row["id"])) for row in page]


def _enrichment(conn, job_id: str) -> dict:
    """A job in `enrich` mode (ADR-0090): what the intake made of the baseline, whether the
    worker has validated it against the JSON schemas, and how many rows have each
    `enrichment_status` (none until Stage 3r writes them).  Never the bundle itself, and
    the objects left out are the first EXCLUDED_LISTED with their total: the whole list
    is GET /api/jobs/{id}/baseline/intake."""
    base = conn.execute(
        "SELECT intake_json, validated FROM job_baselines WHERE job_id=?", (job_id,)).fetchone()
    counts: dict[str, dict[str, int]] = {}
    for table in ("entities", "relationships"):
        rows = conn.execute(
            f"SELECT enrichment_status, COUNT(*) AS n FROM {table} "
            "WHERE job_id=? AND enrichment_status IS NOT NULL GROUP BY enrichment_status", (job_id,)).fetchall()
        counts[table] = {r["enrichment_status"]: r["n"] for r in rows}
    intake = json.loads(base["intake_json"]) if base else None
    if intake is not None:
        intake["excluded_total"] = len(intake["excluded"])
        intake["excluded"] = intake["excluded"][:EXCLUDED_LISTED]
    return {"intake": intake, "validated": bool(base and base["validated"]), "counts": counts}


def _stage_report(run_config_json: str | None) -> list[dict] | None:
    """The stage report stored in the job's run config, each entry with its stage's label;
    None when there is none (a job that has not run, or one from before ADR-0059)."""
    try:
        report = json.loads(run_config_json).get("stage_report") if run_config_json else None
    except (ValueError, AttributeError):
        return None
    if not isinstance(report, list):
        return None
    return [{**s, "label": STAGE_LABELS.get(str(s.get("stage")), s.get("stage"))}
            for s in report if isinstance(s, dict)]


#: Defense in depth: `api/run_config.py` captures an allow-list that already
#: excludes anything looking like a credential or an address, but a row written
#: by anything else must not serve one either (ADR-0112).
_SENSITIVE_ENV_KEY = re.compile(r"API_KEY|TOKEN|SECRET|BASE_URL|PROXY", re.IGNORECASE)


def _run_config(run_config_json: str | None) -> dict | None:
    """The stored run config without its stage report (served as `stages`): the
    allow-listed environment, the manifest and the stage availability of the run
    (ADR-0094 item 13, read from the interface per ADR-0112).  It holds no secret —
    `api/run_config.py` captures an allow-list, never a scan of the environment —
    and `env` keys that look sensitive are dropped here again, whatever wrote them.
    None when there is none or it does not parse."""
    try:
        rc = json.loads(run_config_json) if run_config_json else None
    except ValueError:
        return None
    if not isinstance(rc, dict):
        return None
    rc = dict(rc)
    rc.pop("stage_report", None)
    env = rc.get("env")
    if isinstance(env, dict):
        rc["env"] = {k: v for k, v in env.items() if not _SENSITIVE_ENV_KEY.search(str(k))}
    return rc


@router.get("/{job_id}", response_model=JobDetail, response_model_exclude_unset=True)
def get_job(job_id: str):
    """One job: its status, its counts and, in enrich mode, its enrichment summary. Answer 404 when the job does not
    exist."""
    with get_conn() as conn:
        # Named columns (#1405): `*` would also read the bundle, with the source file twice in it, and the ledger.
        row = conn.execute(
            "SELECT id, original_filename, status, report_text, tlp_level, pap_level, created_at, updated_at, "
            "pipeline_mode, extraction_scope_json, run_config_json, parent_job_id, run_label, "
            "run_config_overrides_json, priority FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Job not found")
        entity_count = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE job_id=?", (job_id,)
        ).fetchone()[0]
        rel_count = conn.execute(
            "SELECT COUNT(*) FROM relationships WHERE job_id=?", (job_id,)
        ).fetchone()[0]
        enrichment = _enrichment(conn, job_id) if row["pipeline_mode"] == "enrich" else None

    job = {
        "id": row["id"],
        "original_filename": row["original_filename"],
        "status": row["status"],
        "report_text": row["report_text"],
        "tlp_level": row["tlp_level"],
        "pap_level": row["pap_level"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "pipeline_mode": row["pipeline_mode"],
        "extraction_scope": _extraction_scope(row["extraction_scope_json"]),
        "entity_count": entity_count,
        "relationship_count": rel_count,
        "priority": queue_priority.LABELS[row["priority"]],
    }
    if enrichment is not None:
        job["enrichment"] = enrichment
    stages = _stage_report(row["run_config_json"])
    if stages is not None:
        job["stages"] = stages
    run_config = _run_config(row["run_config_json"])
    if run_config is not None:
        job["run_config"] = run_config
    # The rerun lineage (#690, migration 29): a child job names its parent and
    # carries the label and the validated overrides of its run.
    job["parent_job_id"] = row["parent_job_id"]
    job["run_label"] = row["run_label"]
    if row["run_config_overrides_json"]:
        try:
            job["run_config_overrides"] = json.loads(row["run_config_overrides_json"])
        except ValueError:
            job["run_config_overrides"] = None
    return job


_NO_BASELINE: dict[int | str, dict[str, Any]] = {404: {"description": "No such job, or a job with no baseline."}}
# The two baseline routes answer the stored text as JSON: the bundle, or the intake (BaselineIntake).
_BASELINE_JSON: dict[int | str, dict[str, Any]] = {200: {
    "description": "The JSON text stored for the job (bytes as received, or the intake).",
    "content": {"application/json": {}},
}}


@router.get("/{job_id}/baseline", responses={**_NO_BASELINE, **_BASELINE_JSON})
def get_baseline(job_id: str):
    """The STIX bundle the job was created from (ADR-0090), byte for byte, as a download."""
    with get_conn() as conn:
        row = conn.execute("SELECT bundle_json FROM job_baselines WHERE job_id=?", (job_id,)).fetchone()
    if not row:
        raise HTTPException(404, "No baseline for this job")
    return Response(row["bundle_json"], media_type="application/json",
                    headers={"Content-Disposition": f"attachment; filename=\"{job_id}_baseline.json\""})


@router.get("/{job_id}/baseline/intake", responses={**_NO_BASELINE, **_BASELINE_JSON})
def get_baseline_intake(job_id: str):
    """What the intake made of the job's baseline, whole: the counts, every object left out and
    why, the reports, the markings.  `GET /api/jobs/{id}` carries the first of the exclusions."""
    with get_conn() as conn:
        row = conn.execute("SELECT intake_json FROM job_baselines WHERE job_id=?", (job_id,)).fetchone()
    if not row:
        raise HTTPException(404, "No baseline for this job")
    return Response(row["intake_json"], media_type="application/json")


@router.patch("/{job_id}", response_model=StatusResult, response_model_exclude_unset=True,
               responses=_BUNDLE_REFUSED)
def update_job_status(job_id: str, patch: StatusPatch):
    """Set a job's status.  409 while a worker runs the job (#385, as DELETE does), 409 for a
    cancelled job -- its terminal state stands until it is run again (#1150) -- 409 for
    `completed` while the stored bundle is one the STIX schemas refused (see finalize), and 409
    while a full rebuild (quick = 0) is pending or running (#1879): it ends by completing the job.
    A quick rebuild never completes the job, so it does not refuse."""
    valid = {"for_review", "reviewing", "completed", "failed"}
    if patch.status not in valid:
        raise HTTPException(400, f"Invalid status. Valid: {valid}")
    running = False
    cancelled = False
    rebuilding = False
    refused: list[str] | None = None
    conflict: str | None = None
    rowcount = 0
    with _lock:
        with get_conn() as conn:
            # Read and write under the same lock and connection: a rebuild
            # cannot slip its verdict in between.
            row = conn.execute(
                "SELECT status, bundle_json IS NULL AS no_bundle, bundle_validation, bundle_validation_errors, "
                f"{_FULL_REBUILD_WAITS} AS rebuilding "
                "FROM jobs WHERE id=?", (job_id,)
            ).fetchone()
            rebuilding = bool(row and row["rebuilding"])
            if row and row["status"] == "processing":
                # The heartbeat stamps only `processing` rows: a status set here
                # would leave the job unleased, and requeue_orphans would never
                # take it back.
                running = True
            elif row and row["status"] == "cancelled":
                # A cancel is terminal like any other (#1150): the job is run again
                # (POST /api/jobs/{id}/rerun) rather than moved by hand.
                cancelled = True
            elif patch.status == "completed":
                if row and row["bundle_validation"] == "invalid":
                    refused = _stored_errors(row["bundle_validation_errors"])
                elif row and (row["no_bundle"]
                              or row["status"] in ("uploaded", "queued")):
                    # A job still in a worker-execution state, or without a
                    # built bundle, must not be marked completed.
                    conflict = (f"job is {row['status']!r} with no STIX bundle yet")
            if not running and not cancelled and refused is None and conflict is None and not rebuilding:
                if patch.status == "completed":
                    # The guard is repeated in the UPDATE's WHERE so a worker
                    # writing concurrently cannot slip between the SELECT and
                    # the UPDATE -- nor a cancel (#1150), nor a rebuild (#1879).
                    result = conn.execute(
                        "UPDATE jobs SET status=?, updated_at=? WHERE id=? "
                        "AND bundle_json IS NOT NULL "
                        "AND bundle_validation IS DISTINCT FROM 'invalid' "
                        "AND status NOT IN ('uploaded','queued','processing','cancelled') "
                        f"AND NOT {_FULL_REBUILD_WAITS}",
                        (patch.status, now_iso(), job_id),
                    )
                else:
                    # Same guard as DELETE's: a worker may claim the job after the SELECT,
                    # and a cancel may commit between the two statements (#1150).
                    result = conn.execute(
                        "UPDATE jobs SET status=?, updated_at=? WHERE id=? "
                        "AND status NOT IN ('processing','cancelled') "
                        f"AND NOT {_FULL_REBUILD_WAITS}",
                        (patch.status, now_iso(), job_id),
                    )
                conn.commit()
                rowcount = result.rowcount
                if rowcount == 0 and row is not None:
                    again = conn.execute(
                        f"SELECT status, {_FULL_REBUILD_WAITS} AS rebuilding FROM jobs WHERE id=?", (job_id,)
                    ).fetchone()
                    running = again is not None and again["status"] == "processing"
                    cancelled = again is not None and again["status"] == "cancelled"
                    rebuilding = again is not None and bool(again["rebuilding"])
                    if again is None:
                        # Deleted between the SELECT and the UPDATE: a 404, not the 409 of a job still running (#765).
                        row = None
    # Raise outside the lock so the lock is always released cleanly
    if running:
        raise HTTPException(409, _PROCESSING_DETAIL)
    if cancelled:
        raise HTTPException(409, "Cannot change the status of a cancelled job: run it again instead")
    if refused is not None:
        raise _bundle_refused(refused)
    if conflict is not None:
        raise HTTPException(409, f"Cannot mark job completed: {conflict}")
    if rebuilding:
        raise HTTPException(409, _REBUILDING_DETAIL)
    if rowcount == 0:
        if row is not None and patch.status == "completed":
            raise HTTPException(409, "Cannot mark job completed: no STIX bundle or still running")
        raise HTTPException(404, "Job not found")
    return {"status": patch.status}


_CANCEL_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: {"description": "No such job."},
    409: {"description": "The job is not queued or processing (`detail` names its status)."},
}


@router.post("/{job_id}/cancel", response_model=CancelResult, response_model_exclude_unset=True,
             responses=_CANCEL_RESPONSES)
@limiter.limit("10/minute")
def cancel_job(request: Request, job_id: str, user: User | None = Depends(current_user)):
    """Stop a queued or processing job (#1150).

    The job's status becomes `cancelled` in one transaction that also stores its `done` event
    ({"status": "cancelled"}), so the SSE stream and every reader see one terminal state.  A
    queued job is never claimed again; a processing one stops through two mechanisms: the
    subprocess notices the cancel within the hooks' check period, and the queue loop's safety
    net terminates what is left of it.  A finalize whose result arrives afterwards writes
    nothing over the cancel (_finalize_job's status guard).

    Only the LLM checkpoint of the job is cleaned up, after the commit and through the same
    intent records as a DELETE (#724).  The source document is kept: a cancelled report is run
    again (POST /api/jobs/{id}/rerun) from the same upload.

    409 when the job is not queued or processing (`detail` names its status); 404 when it does
    not exist.  Limited to 10 requests per minute."""
    by = user.username if user is not None else None
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # FOR UPDATE (#1150): orders this transaction against the other writers of the
                # same row -- DELETE locks it too (_delete_job), as do a concurrent claim and
                # cancel.  Without the lock the conditional UPDATE below would still leave a
                # correct terminal state (its status test and the rollback refuse a stale
                # write); the lock is kept so that two concurrent cancels answer with the exact
                # 409 above instead of racing, and a DELETE arriving mid-cancel waits for it.
                # No test covers that race -- this is defence the fiche asked for, not a
                # behaviour a test proves (bugs audit, mutant d).
                row = conn.execute("SELECT status FROM jobs WHERE id=? FOR UPDATE", (job_id,)).fetchone()
                if row is None:
                    raise HTTPException(404, "Job not found")
                if row["status"] not in ("queued", "processing"):
                    raise HTTPException(409, f"the job is not queued or processing (status: {row['status']})")
                cur = conn.execute(
                    "UPDATE jobs SET status='cancelled', worker_id=NULL, heartbeat_at=NULL, updated_at=? "
                    "WHERE id=? AND status IN ('queued','processing')",
                    (now_iso(), job_id),
                )
                if (cur.rowcount or 0) != 1:
                    # Unreachable under FOR UPDATE (the row is locked until this commits);
                    # the status test is repeated here for the same reason as PATCH's.
                    raise HTTPException(409, f"the job is not queued or processing (status: {row['status']})")
                # Fixed label: the progress stream is read by readers, so it never carries the
                # name of whoever cancelled (tour 1 decision).  The audit log below keeps it.
                _insert_progress_event(conn, job_id, EVENT_STAGE, {"label": "Cancelled"})
                _insert_progress_event(conn, job_id, EVENT_DONE, {"status": "cancelled"})
                # Only the checkpoint (#1150): the source stays for the rerun.  The intent to
                # remove commits with the status change (#724); the removal runs after it.
                checkpoints = [path for path in (output_dir() / f"{job_id}_stage3.ckpt.json",
                                                 output_dir() / f"{job_id}_stage3.ckpt.tmp")
                               if path.exists()]
                _record_file_cleanups(conn, job_id, checkpoints)
    logger.info(f"[cancel] job {one_line(job_id)} cancelled" + (f" by {by}" if by else ""))
    _run_file_cleanups(job_id)
    return {"job_id": job_id, "status": "cancelled"}


_PRIORITY_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: {"description": "No such job."},
    409: {"description": "The job is not waiting any more (`detail` names its status)."},
}


@router.put("/{job_id}/priority", response_model=PriorityResult, responses=_PRIORITY_RESPONSES)
@limiter.limit("60/minute")
def set_job_priority(request: Request, job_id: str, change: PriorityChange):
    """Change the place of a waiting job in the queue (#683): low, normal or high.

    A level is a head start of QUEUE_PRIORITY_HEAD_START_MIN minutes: a high job is taken as if it had been sent
    that much earlier, so it overtakes only the normal jobs that have not waited that long.  A job that a worker
    has started is never stopped for another one: 409, as for any job that no longer waits."""
    level = queue_priority.LEVELS[change.priority]
    with _lock, get_conn() as conn, transaction(conn):
        # FOR UPDATE: a worker that claims the job in the same moment is either before (409) or after the change.
        row = conn.execute("SELECT status, priority, created_at FROM jobs WHERE id=? FOR UPDATE", (job_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Job not found")
        if row["status"] not in ("uploaded", "queued"):
            raise HTTPException(409, f"the job is not waiting (status: {row['status']})")
        conn.execute("UPDATE jobs SET priority=?, queue_from=?, updated_at=? WHERE id=?",
                     (level, queue_priority.queue_from(row["created_at"], level), now_iso(), job_id))
    request.state.audit_detail = {"priority_before": queue_priority.LABELS[row["priority"]],
                                  "priority": change.priority}
    return {"job_id": job_id, "priority": change.priority}


_SOURCE_INFO_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: {"description": "No such job."},
    409: {"description": "The job is uploaded, queued or processing: its run must finish first (`detail` names "
                         "its status)."},
    422: {"description": "A value is refused: a publisher over 200 characters or with a control character, an "
                         "address that is not http(s) or carries a user name or a password, or a reliability "
                         "outside A to F."},
}


def _source_info_out(info: report_source.SourceInfo | None) -> dict[str, Any]:
    """The ReportSource answer for a stored source (all null when none is stored)."""
    if info is None:
        return {"publisher": None, "url": None, "reliability": None, "origin": None}
    return dict(info)


@router.get("/{job_id}/source-info", response_model=ReportSource, responses={404: {"description": "No such job."}})
def get_source_info(job_id: str):
    """The source of the report as the bundle's Report states it (#978): publisher, address, reliability and
    who set them.  404 when the job does not exist."""
    refuse_nul_id(job_id)
    with get_conn() as conn:
        row = conn.execute("SELECT source_info_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Job not found")
    return _source_info_out(report_source.loads(row["source_info_json"]))


@router.put("/{job_id}/source-info", response_model=ReportSource, responses=_SOURCE_INFO_RESPONSES)
@limiter.limit("60/minute")
def set_source_info(request: Request, job_id: str, change: ReportSourceChange):
    """Set the source of the report (#978): the publisher, the address and the reliability, all three replaced.
    An empty value clears it; origin becomes `analyst`.  The review revision moves with the write, so the stored
    bundle is stale until the report is finalized again (ADR-0086).

    409 while the job is uploaded, queued or processing (the same rule as finalize), 404 when it does not exist."""
    refuse_nul_id(job_id)
    info = report_source.make(change.publisher, change.url, change.reliability, "analyst")
    with _lock, get_conn() as conn, transaction(conn):
        # FOR UPDATE: a worker that claims the job in the same moment is either before (409) or after the write.
        row = conn.execute("SELECT status FROM jobs WHERE id=? FOR UPDATE", (job_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Job not found")
        if row["status"] in FINALIZE_REFUSED_STATUSES:
            raise HTTPException(409, f"Cannot change the source of a job that is {row['status']!r}: wait until its "
                                     "run has finished")
        conn.execute(
            "UPDATE jobs SET source_info_json=?, review_revision = review_revision + 1, updated_at=? WHERE id=?",
            (report_source.dumps(info) if info is not None else None, now_iso(), job_id),
        )
    return _source_info_out(info)


_FINALIZE_RESPONSES: dict[int | str, dict[str, Any]] = {
    202: {"model": FinalizeAccepted, "description": "Queued (the default, #1063): the rebuild is recorded in "
        "`rebuild_jobs` and a worker runs it, not this request.  The body carries the job's revisions and whether "
        "the stored bundle is already stale; poll GET /api/jobs/{job_id}/bundle/status or wait for the "
        "`bundle_ready` SSE event before re-reading the bundle."},
    404: {"description": "No such job (also when it is deleted while it is rebuilt)."},
    429: {"description": "Rate limit exceeded (10 requests per minute, per user or per address, #697; #1182), "
                         "or, with `sync=1`, REBUILD_MAX_CONCURRENT rebuilds are already running."},
    409: {"description": "Stage 5's STIX 2.1 schemas refused the bundle (`detail` is "
                         "{\"validation\": \"invalid\", \"errors\": [...]}) — only with `sync=1`, the rebuild "
                         "ran in the request; or the job is uploaded, queued "
                         "or processing (`detail` is a text: finalize waits for the worker) or cancelled "
                         "(#1150: run it again instead)."},
}


def bundle_is_stale(conn, job_id: str) -> bool:
    """Whether the job's stored bundle is not the one its current rows build (#1063).

    True when `review_revision` moved past `bundle_review_revision` (ADR-0086), or a
    rebuild is pending, running or failed in `rebuild_jobs`: a full finalize of rows that
    are already built moves no revision, and completes the job only when it ends.  A NULL
    `bundle_review_revision` (no bundle stored yet) counts as stale.
    """
    row = conn.execute(
        "SELECT (j.review_revision IS DISTINCT FROM j.bundle_review_revision) "
        "OR EXISTS (SELECT 1 FROM rebuild_jobs r WHERE r.job_id = j.id AND r.status IN ('pending','running','failed')) "
        "FROM jobs j WHERE j.id=?",
        (job_id,),
    ).fetchone()
    return bool(row[0]) if row else False


def _enqueue_rebuild(job_id: str, quick: bool, mode: str | None, row) -> JSONResponse:
    """Record the rebuild request in `rebuild_jobs` and answer 202 (#1063).

    One row per job (`job_id` is the primary key), so a burst of finalize requests
    coalesces into one rebuild: on conflict the row keeps the highest
    `requested_revision` and takes the latest `mode`; a full request that waits or runs stays
    full when a quick one joins it, so its `completed` is neither lost nor hidden from the
    guard of a status change (#1879); a `done`/`failed` row is
    reset to `pending`, except a `failed` row carrying the quarantine marker written by
    `requeue_orphan_rebuilds`, which keeps its attempts counter so one more crash puts
    it back in quarantine (#1173): every SET expression reads the pre-upsert row, so the
    counter sees that marker before the same statement clears `result`.  A request that arrives while a worker
    runs the rebuild bumps the row, and the worker puts it back to `pending` when its
    build finishes if that request was not covered by the build.
    """
    if row["status"] in FINALIZE_REFUSED_STATUSES:
        raise HTTPException(409, f"Cannot finalize a job that is {row['status']!r}: wait until its run "
                                 "has finished")
    from api import queue_loop

    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # #1140: lock the report's row before the write, so a DELETE that commits from
                # here waits for this transaction instead of racing it.  FOR KEY SHARE, not
                # FOR UPDATE: a concurrent review write is not blocked by it.
                locked = conn.execute(
                    "SELECT status, review_revision, bundle_review_revision FROM jobs WHERE id=? FOR KEY SHARE",
                    (job_id,),
                ).fetchone()
                if locked is None:
                    raise HTTPException(404, "Job not found")
                # The status and revision are those of the lock, not of the read above it: a claim
                # or a review write may have committed in between (#1574).
                if locked["status"] in FINALIZE_REFUSED_STATUSES:
                    raise HTTPException(409, f"Cannot finalize a job that is {locked['status']!r}: wait until its run "
                                             "has finished")
                conn.execute(
                    "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, "
                    "attempts, created_at, quick, mode, result) "
                    "VALUES (?,?, 'pending', NULL, NULL, 0, ?, ?, ?, NULL) "
                    "ON CONFLICT (job_id) DO UPDATE SET "
                    " requested_revision = GREATEST(rebuild_jobs.requested_revision, excluded.requested_revision), "
                    " quick = CASE WHEN rebuild_jobs.status IN ('pending','running') "
                    "              THEN LEAST(rebuild_jobs.quick, excluded.quick) ELSE excluded.quick END, "
                    " mode = excluded.mode, "
                    " status = CASE WHEN rebuild_jobs.status IN ('done','failed') THEN 'pending' "
                    "               ELSE rebuild_jobs.status END, "
                    " attempts = CASE WHEN rebuild_jobs.status = 'done' "
                    "                   OR (rebuild_jobs.status = 'failed' "
                    "                       AND COALESCE(rebuild_jobs.result, '') NOT LIKE 'quarantined%') "
                    "                 THEN 0 ELSE rebuild_jobs.attempts END, "
                    " worker_id = CASE WHEN rebuild_jobs.status IN ('done','failed') THEN NULL "
                    "                  ELSE rebuild_jobs.worker_id END, "
                    " heartbeat_at = CASE WHEN rebuild_jobs.status IN ('done','failed') THEN NULL "
                    "                     ELSE rebuild_jobs.heartbeat_at END, "
                    " result = CASE WHEN rebuild_jobs.status IN ('done','failed') THEN NULL "
                    "               ELSE rebuild_jobs.result END",
                    (job_id, locked["review_revision"], now_iso(), 1 if quick else 0, mode),
                )
                fresh = conn.execute(
                    "SELECT status, review_revision, bundle_review_revision FROM jobs WHERE id=?", (job_id,)
                ).fetchone()
                if fresh is None:
                    # Deleted between the read in the route and this write: 404, and the
                    # transaction rolls the upsert back, so no orphan row is left.
                    raise HTTPException(404, "Job not found")
                stale = bundle_is_stale(conn, job_id)
                queue_loop.notify_rebuild_queued(conn)
    # This process runs the jobs (role `all`): kick the loop so the rebuild starts
    # before the response is written, as enqueueing a job does (ADR-0046 item 5).
    if queue_loop.role() == "all":
        try:
            queue_loop.start_embedded().kick()
        except Exception as exc:
            logger.error("Could not kick the queue loop after queueing a rebuild of %s: %s",
                         one_line(job_id), error_text(exc))
    return JSONResponse(status_code=202, content={
        "status": fresh["status"],
        "review_revision": fresh["review_revision"],
        "bundle_review_revision": fresh["bundle_review_revision"],
        "bundle_stale": stale,
    })


# The rebuilds this process runs inside a request (`sync=1`): as many as a queue loop runs.
_SYNC_LOCK = threading.Lock()
_sync_rebuilds = 0
_SYNC_RETRY_AFTER_S = 30


@contextmanager
def _sync_rebuild_place():
    """Hold one place for a synchronous rebuild; 429 with Retry-After when all are taken."""
    from api import queue_loop

    global _sync_rebuilds
    with _SYNC_LOCK:
        if _sync_rebuilds >= queue_loop.REBUILD_MAX_CONCURRENT:
            raise HTTPException(429, "Too many rebuilds are running; try again later",
                                headers={"Retry-After": str(_SYNC_RETRY_AFTER_S)})
        _sync_rebuilds += 1
    try:
        yield
    finally:
        with _SYNC_LOCK:
            _sync_rebuilds -= 1


@router.post("/{job_id}/finalize", response_model=FinalizeResult, response_model_exclude_unset=True,
             responses=_FINALIZE_RESPONSES)
@limiter.limit("10/minute")
def finalize_job(request: Request, job_id: str, quick: bool = False, sync: bool = False,
                 mode: str | None = Query(None, description="Export mode of the rebuilt bundle (ADR-0111): "
                                              "'all' (default), 'reviewed_only' (accepted rows) or "
                                              "'human_only' (accepted by an analyst). Without it, the stored bundle's "
                                              "mode is kept, else the installation default EXPORT_MODE.")):
    """
    Re-run Stages 4+5 and regenerate the STIX bundle.

    By default the rebuild is asynchronous (#1063): the request records it in
    `rebuild_jobs` and answers 202 with the job's revisions and `bundle_stale`, and
    a worker runs it — the queue loop claims the row as it claims a queued job
    (ADR-0046) — so the request does not wait for Stages 4+5.  The client polls
    GET /api/jobs/{job_id}/bundle/status, or waits for the `bundle_ready` SSE
    event, then re-reads the bundle.

    sync=1 — the debug mode: the rebuild runs in the request, as it did before
    #1063, and the 200 response describes the rebuilt bundle.  At most
    REBUILD_MAX_CONCURRENT such requests run at once: 429 with Retry-After beyond.

    quick=false (default) — full finalize: the rebuild also completes the job.
        Used when the reviewer clicks the Finalize button.

    quick=true — fast finalize: used by the debounced auto-finalize triggered
        after every entity/relationship change so the bundle stays current
        without user action.  It rebuilds the bundle only: the report keeps its
        status (completing it is the reviewer's click).
        Call via POST /api/jobs/{id}/finalize?quick=true

    mode — the export mode of the bundle of record for this report (ADR-0111,
        #929): "all", "reviewed_only" or "human_only".  It is stamped into the bundle and
        recorded in the build record; the other export stays available on
        GET /bundle?mode=….  400 for any other value.

    With sync=1, 409 when Stage 5's JSON schemas refuse the rebuilt bundle: the
    job is not completed (one that was goes back to for_review) and the
    response lists the first errors.  The 200 response of a success carries the
    bundle's `validation`: validated, unverified (schemas missing) or unknown,
    and its `export_mode`.

    409 too for a job that is uploaded, queued, processing (#757) or cancelled (#1150), in both
    modes: the worker owns the former, the cancel the latter, so nothing is rebuilt, published
    or written.  404 when the job does not exist (also when it is deleted while it is
    rebuilt, sync mode); 500 is a rebuild that failed while the job exists
    (sync mode).

    Limited to 10 requests per minute, counted per signed-in user like every limited route
    (#1182, the key of #697): each accepted request queues a rebuild, so the cost is bounded
    in time as well as per report.
    """
    if mode is not None and mode not in EXPORT_MODES:
        raise HTTPException(400, f"Invalid export mode {mode!r}. Valid: {list(EXPORT_MODES)}")
    with get_conn() as conn:
        require_job(conn, job_id)
        row = conn.execute(
            "SELECT status, review_revision, bundle_review_revision FROM jobs WHERE id=?", (job_id,)
        ).fetchone()

    if row is not None and row["status"] == "cancelled":
        # A cancel is terminal like any other (#1150): neither mode rebuilds or publishes
        # over it -- the job is run again (POST /api/jobs/{id}/rerun) instead.
        raise HTTPException(409, "Cannot finalize a cancelled job: run it again instead")

    if not sync:
        return _enqueue_rebuild(job_id, quick, mode, row)

    try:
        with _sync_rebuild_place():
            bundle_json = re_run_final_stages(job_id, quick=quick, mode=mode)
    except BundleInvalidError as exc:
        raise _bundle_refused(exc.errors) from exc
    except FinalizeOvertaken as exc:
        raise HTTPException(409, "Review decisions changed during every rebuild; finalize again "
                                 "once the review settles") from exc
    except FinalizeRefused as exc:
        raise HTTPException(409, f"Cannot finalize a job that is {exc.status!r}: wait until its run "
                                 "has finished") from exc
    if bundle_json is None:
        with get_conn() as conn:
            require_job(conn, job_id)          # deleted meanwhile: 404, not a failed rebuild
        raise HTTPException(500, "Finalize failed — check server logs")

    with get_conn() as conn:
        row = conn.execute(
            "SELECT status, bundle_validation, bundle_build_json FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
    return {"status": row["status"] if row else "completed", "bundle_size": len(bundle_json),
            "validation": (row["bundle_validation"] if row else None) or "unknown",
            # The one fallback everywhere (ADR-0111): the caller's mode, else the
            # stored build's, else the installation default EXPORT_MODE.
            "export_mode": bundle_export.resolve_export_mode(
                mode, row["bundle_build_json"] if row else None)}


class _NotDeleted(Exception):
    """The guarded DELETE of the jobs row matched nothing: roll the transaction back."""


# The cutoff of the retention sweep in progress (sweep_expired_jobs), or None.  While it is set,
# _delete_job deletes a job only if it is still expired, and its DELETE repeats that test (#488).
_sweep_cutoff: ContextVar[str | None] = ContextVar("sweep_cutoff", default=None)


def _delete_job(job_id: str) -> bool:
    """Delete one job's DB rows and files. Returns False if it did not exist.

    Shared by the DELETE route and the retention sweep so both apply the exact
    same cleanup — a second copy of this would drift the moment one of them
    gained a new output file type.

    Under the sweep (`_sweep_cutoff` set) a job that is queued, processing, was
    updated after the cutoff, or had a human decision after it (`activity_at`,
    #723) is kept, and so is one that changes between the read below and the
    DELETE: the sweep's list is only a choice of candidates, the DELETE decides.
    Returns False then, not 409.
    """
    cutoff = _sweep_cutoff.get()
    with _lock:
        with get_conn() as conn:
            # Fetch original_filename BEFORE deleting — needed to locate output files
            row = conn.execute(
                "SELECT id, original_filename, status, updated_at, activity_at FROM jobs WHERE id=?", (job_id,)
            ).fetchone()
            if not row:
                return False
            if cutoff is not None and (row["status"] in ("queued", "processing")
                                       or row["updated_at"] >= cutoff
                                       or (row["activity_at"] or "") >= cutoff):
                return False
            if row["status"] == "processing":
                # Deleting a running job would orphan the worker's writes
                # (progress_events rows, output/ files) mid-pipeline.
                raise HTTPException(409, _PROCESSING_DETAIL)
            # From here on the id is the one the database holds (a uuid the
            # server generated), never the request's string: it names files.
            job_id, original_filename = row["id"], row["original_filename"]
            # The files are listed now, while the job still names them; their removal
            # is recorded in the transaction below and done after its commit (#724).
            files = _job_file_paths(job_id, original_filename)

            # One transaction: the connection is autocommit, so without this
            # each DELETE would commit separately and a crash mid-delete would
            # leave orphaned rows.
            try:
                with transaction(conn):
                    # Lock the job's row before deleting anything: a finalize that holds it
                    # (FOR KEY SHARE, #1140) commits its rebuild_jobs row first, and the
                    # DELETE below then removes it with the job.
                    conn.execute("SELECT 1 FROM jobs WHERE id=? FOR UPDATE", (job_id,))
                    # Delete children first so a crash mid-delete doesn't leave orphaned rows
                    # (the FK CASCADE would do this automatically when foreign_keys=ON, but
                    # deleting explicitly makes the order safe regardless of PRAGMA state)
                    conn.execute("DELETE FROM entities WHERE job_id=?", (job_id,))
                    conn.execute("DELETE FROM relationships WHERE job_id=?", (job_id,))
                    conn.execute("DELETE FROM progress_events WHERE job_id=?", (job_id,))
                    # The job's queued rebuild, if any, goes with it (#1063).
                    conn.execute("DELETE FROM rebuild_jobs WHERE job_id=?", (job_id,))
                    # The foreign key would do it; deleting explicitly keeps the order safe, as for the rows above.
                    conn.execute("DELETE FROM job_baselines WHERE job_id=?", (job_id,))
                    # The status test is part of the DELETE: a worker may claim
                    # the job between the SELECT above and here.  Under the sweep
                    # the expiry is tested here too, for the same reason (#488), on both clocks:
                    # a decision committed since the read above renews `activity_at` (#723).
                    # 0 rows rolls the children back with it.
                    if cutoff is None:
                        cur = conn.execute(
                            "DELETE FROM jobs WHERE id=? AND status <> 'processing'", (job_id,)
                        )
                    else:
                        cur = conn.execute(
                            "DELETE FROM jobs WHERE id=? AND status NOT IN ('queued','processing') "
                            "AND updated_at < ? AND (activity_at IS NULL OR activity_at < ?)",
                            (job_id, cutoff, cutoff),
                        )
                    if cur.rowcount == 0:
                        raise _NotDeleted
                    # The intent to remove each file commits with the deletes (#724): a failure
                    # after the commit leaves a row that names the file, and a retry finds it.
                    _record_file_cleanups(conn, job_id, files)
            except _NotDeleted:
                again = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
                if not again or cutoff is not None:
                    return False
                raise HTTPException(409, _PROCESSING_DETAIL) from None

    # The files go AFTER the commit.  A file that cannot be removed keeps its intent row
    # (job_file_cleanups) and is retried; the rows of the job are already gone.
    _run_file_cleanups(job_id)
    return True


def may_delete(user: User, imported_by: str | None) -> bool:
    """An admin deletes any report; an analyst only one they imported.  A report with
    no owner (stored before migration 18) is an admin's to delete."""
    return user.role == "admin" or (imported_by is not None and imported_by == user.id)


@router.delete("/{job_id}", response_model=DeleteResult, response_model_exclude_unset=True,
               responses={403: {"description": "An analyst deletes only the reports they imported."}})
def delete_job(job_id: str, user: User | None = Depends(current_user)):
    """Delete a job and its files. An analyst may delete only a job they imported, unless they are an admin. Answer 403
    otherwise and 404 when the job does not exist."""
    if user is not None and user.role != "admin":
        row = get_conn().execute("SELECT imported_by FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is not None and not may_delete(user, row["imported_by"]):
            raise HTTPException(403, "Only an admin, or the analyst who imported this report, may delete it")
    if not _delete_job(job_id):
        # The job's rows are gone already: a file an earlier DELETE could not remove is retried now (#724).
        # The answer stays 404.
        _run_file_cleanups(job_id)
        raise HTTPException(404, "Job not found")
    # 200 once the rows are gone.  `files_pending` appears only while files of the job remain on disk:
    # the removal is retried at start-up, on each retention sweep and by a DELETE of this id (#724).
    pending = _pending_file_count(job_id)
    return {"deleted": job_id, **({"files_pending": pending} if pending else {})}


def sweep_expired_jobs(retention_days: int | None = None) -> int:
    """Delete every job that has been idle for longer than the retention window.

    A job is idle when its last update (`updated_at`) and its last human decision
    or edit (`activity_at`, #723; NULL when none is known) are both older than
    the window.  Called periodically by the queue loop (api/queue_loop.py), never
    by a request handler. `queued`/`processing` jobs are excluded regardless of
    age — they are active work, not abandoned output — everything else
    (`uploaded`, `for_review`, `completed`, `failed`) is eligible once stale,
    since a row stuck at `uploaded` past the window is itself an anomaly worth
    clearing rather than a job to protect.

    Returns the number of jobs deleted. A no-op when retention is disabled
    (the default: JOB_RETENTION_DAYS=0), except for the retry of the files
    that deleted jobs still hold, which runs first in every case (#724).
    """
    retry_pending_cleanups()
    days = JOB_RETENTION_DAYS if retention_days is None else retention_days
    if days <= 0:
        return 0

    # Two steps: list the expired ids in one query, then delete each one. The cutoff is set
    # in the `_sweep_cutoff` context variable during the deletes. `_delete_job` reads it and
    # re-checks the job's age, so a job updated after the listing is not deleted. A failure
    # to delete one job is logged and the sweep goes on with the next.
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    try:
        with get_conn() as conn:
            ids = [
                r[0] for r in conn.execute(
                    "SELECT id FROM jobs WHERE status NOT IN ('queued','processing') "
                    "AND updated_at < ? AND (activity_at IS NULL OR activity_at < ?)",
                    (cutoff, cutoff),
                ).fetchall()
            ]
    except Exception as exc:
        logger.error(f"[retention] failed to list expired jobs: "
                     f"{error_text(exc)}")
        return 0

    deleted = 0
    token = _sweep_cutoff.set(cutoff)
    try:
        for job_id in ids:
            try:
                if _delete_job(job_id):
                    deleted += 1
            except Exception as exc:
                logger.error(f"[retention] failed to delete job {one_line(job_id)}: "
                             f"{error_text(exc)}")
    finally:
        _sweep_cutoff.reset(token)

    if deleted:
        logger.info(f"[retention] swept {deleted} job(s) older than {days}d")
    return deleted


# What an imported report may load: its own data: URIs and nothing else.  The viewer's
# sandbox stops scripts but not image or style requests, so a tracking pixel would
# otherwise report the analyst's address to its author (and hang on an air-gapped host).
_SOURCE_CSP = ("default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; "
               "base-uri 'none'; form-action 'none'")
# Types the browser renders as a page (XML through <?xml-stylesheet?>): the policy goes
# on these, not on a PDF, whose viewer it can break.
_PAGE_MIMES = {"text/html", "application/xhtml+xml", "image/svg+xml", "application/xml", "text/xml"}


@router.get("/{job_id}/source", responses={200: {
    "description": "The uploaded report: a PDF inline, or the type its suffix names (DOCX, PPTX, XLSX, "
                   "CSV, HTML, text, Markdown); application/octet-stream for another suffix.",
    "content": {"*/*": {}},
}})
def get_source_file(job_id: str):
    """
    Stream the original uploaded file back to the browser.

    The file is stored as  uploads/{job_id}{original_suffix}  (e.g. .pdf, .docx).
    We glob for it so the caller never needs to know the extension.
    The Content-Type header is set from the file suffix so browsers can render
    PDFs inline and download other formats correctly.
    """
    with get_conn() as conn:
        require_job(conn, job_id)

    matches = list(uploads_dir().glob(f"{job_id}.*"))
    if not matches:
        raise HTTPException(404, "Source file not found — it may have been removed")

    # A URL capture writes two files under this job id: the .pdf the analyst
    # should look at, and the .txt the pipeline actually ingested (ADR-0029).
    # Glob order is arbitrary, so pick the one meant for the viewer rather than
    # whichever the filesystem listed first; `.pdf.part` is a capture that timed
    # out mid-render and must never be served.
    matches = [m for m in matches if m.suffix.lower() != ".part"]
    if not matches:
        raise HTTPException(404, "Source file not found — it may have been removed")
    matches.sort(key=lambda m: (m.suffix.lower() != ".pdf", m.name))

    fpath     = matches[0]
    mime, _   = mimetypes.guess_type(str(fpath))
    mime      = mime or "application/octet-stream"

    headers = {"Content-Disposition": f"inline; filename=\"{fpath.name}\""}
    if mime in _PAGE_MIMES:
        headers["Content-Security-Policy"] = _SOURCE_CSP

    return FileResponse(
        path=str(fpath),
        media_type=mime,
        # inline disposition so PDFs open in the browser instead of downloading
        headers=headers,
    )


# The values of the `X-Bundle-Validation` header: Stage 5's verdict as stored (`validated`, `unverified`),
# or `unknown` when none is stored (a NULL `bundle_validation`).  An `invalid` bundle is a 409, never a header.
BUNDLE_VALIDATION_VALUES = ("validated", "unverified", "unknown")

# The values of the `X-Export-Mode` header (ADR-0111): the export mode the served bundle was built in.
EXPORT_MODE_VALUES = list(EXPORT_MODES)

_MODE_PARAM = Query(None, description="Export mode of the served bundle (ADR-0111): 'all', "
                          "'reviewed_only' (accepted rows, automatically or not) or "
                          "'human_only' (accepted by an analyst). "
                          "Without it, the stored bundle is served. With a mode the stored bundle was not built "
                          "in, that export is built on demand from the current rows (never stored).")


_ATTACHMENTS_PARAM = Query(
    "include", description="'omit' serves the bundle without the bytes of its attached files (the source document): "
                           "each `payload_bin` and `x_opencti_files` `data` is replaced by its size, "
                           "`x_ctiparsor_size_bytes`. That form is for display, it is not a STIX file to import.")

# Is a bundle stored?  NULL and '' both mean no.  Asked of PostgreSQL (#1405), which
# answers from the value's length, without reading megabytes to test their presence.
_HAS_BUNDLE = "COALESCE(bundle_json <> '', FALSE) AS has_bundle"

# The format version of the bundle ETag (#1064): bump it when what is hashed, or
# how it is hashed, changes, so every client's cached tag is refused at once.
_ETAG_FORMAT = b"ctiparsor-bundle-etag-v1"


def bundle_etag(bundle_json: str, validation: str, mode: str, ledger_json: str | None) -> str:
    """The strong ETag of a stored bundle: the sha256 of the four stored parts
    that decide the response — the bundle text, Stage 5's verdict, the resolved
    export mode and the ledger — each length-prefixed (None a single marker byte)
    so no split of the parts gives the same digest.  Computed on the column
    values, before the bundle is parsed."""
    digest = hashlib.sha256()
    digest.update(_ETAG_FORMAT)
    for part in (bundle_json, validation, mode, ledger_json):
        if part is None:
            digest.update(b"\x00")
        else:
            raw = part.encode("utf-8")
            digest.update(b"\x01")
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
    return f'"{digest.hexdigest()}"'


def _select_bundle_export(job_id: str, mode: str | None) -> tuple[Any, str, dict | None, bool]:
    """Resolve the stored or on-demand export, applying the common refusal rules.

    The last value says whether the bundle returned is a stored one older than the review."""
    if mode is not None and mode not in EXPORT_MODES:
        raise HTTPException(400, f"Invalid export mode {mode!r}. Valid: {list(EXPORT_MODES)}")
    with get_conn() as conn:
        # Read before the row: a rebuild publishing in between says stale about a fresh bundle, never the reverse.
        stale = bundle_is_stale(conn, job_id)
        row = conn.execute(
            "SELECT bundle_json, bundle_validation, bundle_validation_errors, bundle_build_json, "
            "bundle_ledger_json, original_filename FROM jobs WHERE id=?",
            (job_id,),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Job not found")
    if not row["bundle_json"]:
        raise HTTPException(404, "Bundle not yet available")
    stored_mode = bundle_export.resolve_export_mode(None, row["bundle_build_json"])
    # A mode asked for by name is always the current rows' (#1360): when the stored
    # bundle is behind them, that export is built on demand like the other one.
    if mode is None or (mode == stored_mode and not stale):
        if row["bundle_validation"] == "invalid":
            raise _bundle_refused(_stored_errors(row["bundle_validation_errors"]))
        return row, stored_mode, None, stale

    try:
        built = build_export_bundle(job_id, mode)
    except BundleInvalidError as exc:
        raise _bundle_refused(exc.errors) from exc
    except FinalizeRefused as exc:
        raise HTTPException(409, f"Cannot build the export while the job is {exc.status!r}") from exc
    if built is None:
        raise HTTPException(404, "Job not found")
    return row, mode, built, False


def _decode_bundle_export(row: Any, built: dict | None) -> tuple[Any, Any, str]:
    """Decode the selected bundle and ledger; a corrupt stored ledger is optional."""
    if built is None:
        try:
            ledger = json.loads(row["bundle_ledger_json"]) if row["bundle_ledger_json"] else None
        except ValueError:
            ledger = None
    try:
        if built is None:
            return json.loads(row["bundle_json"]), ledger, row["bundle_validation"] or "unknown"
        return json.loads(built["bundle_json"]), json.loads(built["ledger_json"]), built["validation"]
    except Exception as exc:
        raise HTTPException(500, "Bundle JSON is corrupted") from exc


@router.get("/{job_id}/bundle", responses={**_BUNDLE_REFUSED, 200: {
    "description": "The stored STIX 2.1 bundle, as JSON (or the other export, built on demand when `mode` "
                   "differs from the stored bundle's mode).",
    "content": {"application/json": {}},
    "headers": {
        "X-Bundle-Validation": {
            "description": "validated, unverified (JSON schemas missing) or unknown (no verdict stored).",
            "schema": {"type": "string", "enum": list(BUNDLE_VALIDATION_VALUES)},
        },
        "X-Export-Mode": {
            "description": "The export mode of the served bundle (ADR-0111): all, reviewed_only or human_only.",
            "schema": {"type": "string", "enum": EXPORT_MODE_VALUES},
        },
        "X-Bundle-Stale": {
            "description": "true when the served bundle is the stored one and it is older than the review (#1874): "
                           "its rows were changed after it was built, and a finalize has not caught up. false "
                           "otherwise, and always false on the on-demand export, built from the current rows.",
            "schema": {"type": "string", "enum": ["true", "false"]},
        },
        "ETag": {
            "description": "The stored bundle's ETag: the sha256 of the bundle, its verdict, its export mode "
                           "and its ledger, quoted.  Absent on the on-demand export.",
            "schema": {"type": "string"},
        },
        "Cache-Control": {
            "description": "no-store on the stored bundle and the on-demand export; the web UI "
                           "revalidates the stored bundle with If-None-Match.",
            "schema": {"type": "string"},
        },
    },
}, 304: {
    "description": "The bundle the browser holds (If-None-Match) is the one served; no body.",
    "headers": {
        "ETag": {
            "description": "The stored bundle's ETag, quoted.",
            "schema": {"type": "string"},
        },
        "X-Bundle-Stale": {
            "description": "true or false, as on the 200 (#1874).",
            "schema": {"type": "string", "enum": ["true", "false"]},
        },
        "Cache-Control": {
            "description": "no-store.",
            "schema": {"type": "string"},
        },
    },
}})
@limiter.limit("10/minute")
def get_bundle(request: Request, job_id: str, mode: str | None = _MODE_PARAM,
               attachments: Literal["include", "omit"] = _ATTACHMENTS_PARAM):
    """The stored bundle, with Stage 5's verdict in the `X-Bundle-Validation`
    header: validated, unverified (JSON schemas missing) or unknown (built
    before the verdict was stored).  409 when the schemas refused it: the graph
    view and the download both read this route, and an invalid bundle is not
    served by either; a rebuild (POST /finalize) that passes replaces it.

    `mode` (ADR-0111, #929) — "all", "reviewed_only" or "human_only" (400 otherwise).  Without
    it, the stored bundle is served, with its own export mode in
    `X-Export-Mode`.  With a mode the stored bundle was not built in, that
    export is rebuilt on demand from the current rows (never stored) and served
    with its own verdict and mode; 409 when the schemas refuse that build too.
    The served JSON always carries `x_ctiparsor_validation` and
    `x_ctiparsor_export_mode` on the Report, so the file alone says both.

    `X-Bundle-Stale` (#1874) is `true` when the stored bundle is served and it is older than the
    review, `false` otherwise, on the 200 and on the 304 alike.  The on-demand export is built from
    the current rows, so it is always `false`.

    The stored bundle carries an `ETag` (#1064) — the sha256 of the bundle, its
    verdict, its export mode and its ledger — with `Cache-Control: no-store`: a
    matching `If-None-Match` gets a 304 and no body, and the browser keeps no
    copy on disk.  The 409 for a refused bundle comes before any 304.  The
    on-demand export carries no ETag and answers `Cache-Control: no-store` too:
    it is never stored, and no proxy keeps a copy of a TLP:RED export either.

    `attachments=omit` (#1405) replaces the bytes of the attached files by their
    size, for a page that draws the bundle: the source document is in it twice.
    Everything else is the same, the refusals included; the two forms have
    different ETags."""
    row, export_mode, built, stale = _select_bundle_export(job_id, mode)
    # The on-demand export is built from the current rows, so only the stored bundle can be stale (#1874).
    stale_header = {"X-Bundle-Stale": "true" if stale else "false"}
    cache_headers = {"Cache-Control": "no-store", **stale_header}
    if built is None:
        # The stored bundle's ETag (#1064): the four stored parts that decide the
        # response, hashed before the bundle is parsed.  A matching If-None-Match
        # gets a 304; the 200 carries the tag and `no-store`.
        etag = bundle_etag(row["bundle_json"], row["bundle_validation"] or "unknown",
                           export_mode, row["bundle_ledger_json"])
        if attachments == "omit":
            etag = f'{etag[:-1]}-no-attachments"'
        cache_headers = {"ETag": etag, "Cache-Control": "no-store", **stale_header}
        if if_none_match_matches(request.headers.get("if-none-match"), etag):
            return Response(status_code=304, headers=cache_headers)
    bundle, ledger, validation = _decode_bundle_export(row, built)
    # Older stored bundles get the report properties on the fly; a baseline
    # Report stays as received, as at build time (ADR-0111).
    bundle_export.stamp_export_props(bundle, mode=export_mode, verdict=validation, ledger=ledger)
    if attachments == "omit":
        bundle_export.omit_attachments(bundle)
    return JSONResponse(bundle, headers={"X-Bundle-Validation": validation, "X-Export-Mode": export_mode,
                                         **cache_headers})


@router.get("/{job_id}/bundle/signed", responses={**_BUNDLE_REFUSED, 200: {
    "description": "A ZIP archive: the export as `<report>_stix.json` and its detached signature as "
                   "`<report>_stix.sig.json`.",
    "content": {"application/zip": {}},
}})
@limiter.limit("10/minute")
def get_signed_bundle(request: Request, job_id: str, mode: str | None = _MODE_PARAM,
                      user: User | None = Depends(current_user)):
    """The export and its Ed25519 signature, in one archive (#692).  The signature covers the exact
    bytes of the file in the archive: `scripts/verify_export_signature.py verify` checks them, and
    refuses a file that was reformatted.

    It proves where the file comes from and that nobody changed it, not that the extraction is right.
    404 when no signing key is configured, 503 when the configured one cannot sign (the message names
    the setting).  409 when the schemas refused the bundle, and when the stored bundle is older than
    the review: finalize the report first, or name a `mode`, which is built from the current rows."""
    if not export_signing.enabled():
        raise HTTPException(404, "Export signing is not configured")
    row, export_mode, built, stale = _select_bundle_export(job_id, mode)
    if stale:
        raise HTTPException(409, "The stored bundle is older than the review: finalize the report, "
                                 "then ask for the signed export again")
    bundle, ledger, validation = _decode_bundle_export(row, built)
    bundle_export.stamp_export_props(bundle, mode=export_mode, verdict=validation, ledger=ledger)
    payload = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
    try:
        envelope = export_signing.sign(payload)
    except export_signing.SigningError as exc:
        logger.warning("[export] job %s: the export cannot be signed: %s", one_line(job_id), one_line(str(exc)))
        raise HTTPException(503, f"The export cannot be signed: {exc}") from exc
    logger.info("[export] job %s: export signed with key %s for user %s, sha256 %s",
                one_line(job_id), envelope.key_id, user.id if user else "-", envelope.payload_sha256)

    suffix = {"reviewed_only": "_stix_accepted_only", "human_only": "_stix_human_reviewed"}.get(export_mode, "_stix")
    stem = summary_filename(row["original_filename"], "markdown").removesuffix("_summary.md") + suffix
    ascii_stem = summary_filename_ascii(row["original_filename"], "markdown").removesuffix("_summary.md") + suffix
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{ascii_stem}.json", payload)
        zf.writestr(f"{ascii_stem}.sig.json", json.dumps(envelope.to_dict(), indent=2))
    disposition = f'attachment; filename="{ascii_stem}_signed.zip"'
    if stem != ascii_stem:
        disposition += f"; filename*=UTF-8''{quote(stem + '_signed.zip', safe='')}"
    return Response(archive.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": disposition, "Cache-Control": "no-store",
                             "X-Bundle-Validation": validation, "X-Export-Mode": export_mode})


@router.get("/{job_id}/bundle/status", response_model=BundleStatus, response_model_exclude_unset=True)
def get_bundle_status(job_id: str):
    """Whether the stored bundle is the one the job's current rows build (#1063).

    404 when the job does not exist.  `bundle_stale` is true while a rebuild is
    pending, running or failed in `rebuild_jobs`, or when `review_revision` moved past the
    revision the stored bundle was built at (ADR-0086).  The async finalize
    (POST /finalize, 202) leaves the client to poll this route — or wait for the
    `bundle_ready` SSE event — before re-reading the bundle.
    """
    with get_conn() as conn:
        require_job(conn, job_id)
        row = conn.execute(
            "SELECT review_revision, bundle_review_revision FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
        stale = bundle_is_stale(conn, job_id)
    return {"review_revision": row["review_revision"],
            "bundle_review_revision": row["bundle_review_revision"],
            "bundle_stale": stale}


@router.get("/{job_id}/bundle/meta", response_model=BundleMeta, response_model_exclude_unset=True)
def get_bundle_meta(job_id: str):
    """What the download will carry, before the analyst chooses an export (ADR-0111,
    #929/#930): the stored bundle's Stage 5 verdict and export mode, the job's rows
    per review state, and how many of them ship unreviewed in mode `all` but not in
    `reviewed_only`.  404 when the job does not exist; `unknown` when no verdict is
    stored yet."""
    with get_conn() as conn:
        row = conn.execute(
            f"SELECT {_HAS_BUNDLE}, bundle_validation, bundle_build_json FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Job not found")
        counts = bundle_export.review_counts(conn, job_id)
    signed = {"signed_export": True} if export_signing.enabled() else {}
    return {
        **signed,
        "validation": (row["bundle_validation"] if row["has_bundle"] else None) or "unknown",
        "export_mode": bundle_export.resolve_export_mode(None, row["bundle_build_json"]),
        "counts": counts,
        "unreviewed": {table: counts[table]["pending"] for table in counts},
    }


@router.get("/{job_id}/bundle/ledger", response_model=BundleLedger, response_model_exclude_unset=True)
@limiter.limit("10/minute")
def get_bundle_ledger(request: Request, job_id: str, mode: str | None = _MODE_PARAM):
    """What Stage 4 did with each entity and relationship row when it built the
    stored bundle (ADR-0061): what each became, what was rewritten, what was
    dropped and why, and why each generated object and edge exists.

    `mode` (ADR-0111) works as on the bundle route: with a mode the stored bundle
    was not built in, the ledger of that export is built on demand (its
    `not_reviewed` drops included); 400 for any other value.

    404 when the bundle predates the ledger (or was written without one); a
    rebuild (POST /finalize?quick=true) produces it.
    """
    if mode is not None and mode not in EXPORT_MODES:
        raise HTTPException(400, f"Invalid export mode {mode!r}. Valid: {list(EXPORT_MODES)}")
    with get_conn() as conn:
        row = conn.execute(
            f"SELECT {_HAS_BUNDLE}, bundle_ledger_json, bundle_build_json FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Job not found")
        if not row["has_bundle"]:
            raise HTTPException(404, "Bundle not yet available")
        stored_mode = bundle_export.resolve_export_mode(None, row["bundle_build_json"])
        if mode is None or mode == stored_mode:
            if not row["bundle_ledger_json"]:
                raise HTTPException(404, "No ledger for this bundle — rebuild it to get one")
            try:
                return json.loads(row["bundle_ledger_json"])
            except Exception as exc:
                raise HTTPException(500, "Bundle ledger JSON is corrupted") from exc

    try:
        built = build_export_bundle(job_id, mode)
    except BundleInvalidError as exc:
        raise _bundle_refused(exc.errors) from exc
    except FinalizeRefused as exc:
        raise HTTPException(409, f"Cannot build the export while the job is {exc.status!r}") from exc
    if built is None:
        raise HTTPException(404, "Job not found")
    try:
        return json.loads(built["ledger_json"])
    except Exception as exc:
        raise HTTPException(500, "Bundle ledger JSON is corrupted") from exc


@router.get(
    "/{job_id}/bundle/lint", response_model=BundleLint, response_model_exclude_unset=True,
    responses={
        **_BUNDLE_REFUSED,
        404: {"description": "Job not found or bundle not yet available."},
        429: {"description": "Rate limit exceeded (10 requests per minute)."},
        500: {"description": "Bundle JSON is corrupted."},
    },
)
@limiter.limit("10/minute")
def get_bundle_lint(request: Request, response: Response, job_id: str) -> LintResult:
    """The consistency report of the stored bundle and its mapping ledger, which never changes Stage 5's verdict.

    It is written with the bundle (#963); for a bundle stored before that, or when the rules changed since, it is
    computed here."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT bundle_json, bundle_ledger_json, bundle_lint_json, bundle_validation, bundle_validation_errors "
            "FROM jobs WHERE id=?", (job_id,),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Job not found")
    if not row["bundle_json"]:
        raise HTTPException(404, "Bundle not yet available")
    if row["bundle_validation"] == "invalid":
        raise _bundle_refused(_stored_errors(row["bundle_validation_errors"]))
    response.headers["Cache-Control"] = "no-store"
    report = stored_report(row["bundle_lint_json"])
    if report is not None:
        return report
    try:
        bundle = json.loads(row["bundle_json"])
    except (ValueError, RecursionError) as exc:
        raise HTTPException(500, "Bundle JSON is corrupted") from exc
    try:
        ledger = json.loads(row["bundle_ledger_json"]) if row["bundle_ledger_json"] else None
    except (ValueError, RecursionError):
        ledger = {}  # Bad ledger; the remaining rules can still run.
    return lint_bundle(bundle, ledger)


@router.get(
    "/{job_id}/review/unlinked-malware", response_model=UnlinkedMalware, response_model_exclude_unset=True,
    responses={
        404: {"description": "Job not found."},
        429: {"description": "Rate limit exceeded (10 requests per minute)."},
    },
)
@limiter.limit("10/minute")
def get_unlinked_malware(request: Request, response: Response, job_id: str) -> UnlinkedMalware:
    """The malware rows of the review that no relationship of the stored bundle cites (#1394).

    Answers `suspended` with a reason when the signal is not reliable: no bundle, a stale or invalid one, no
    usable ledger, or a Stage 3 (or document pass) that did not run, failed or was cut.  The bundle, the
    ledger, the stage report and the rows are read in one snapshot.  Nothing is written."""
    with get_conn() as conn:
        with transaction(conn, snapshot=True):
            row = conn.execute(
                "SELECT run_config_json, bundle_json, bundle_ledger_json, bundle_validation FROM jobs WHERE id=?",
                (job_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "Job not found")
            stale = bundle_is_stale(conn, job_id)
            entities = conn.execute(
                "SELECT id, value, entity_type, accepted FROM entities WHERE job_id=? ORDER BY id", (job_id,),
            ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return UnlinkedMalware(**unlinked_malware(
        bundle_json=row["bundle_json"], ledger_json=row["bundle_ledger_json"],
        validation=row["bundle_validation"], stale=stale,
        stages=_stage_report(row["run_config_json"]), rows=entities,
    ))


# The printable summary's page policy, also set as a <meta> in the HTML itself:
# inline styles only, no script, image, font or form — the page renders from a
# download just as from the API (#695).
_SUMMARY_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


@router.get("/{job_id}/summary", responses={**_BUNDLE_REFUSED, 200: {
    "description": "The readable summary of the report (ADR-0114): `format=markdown` (the default) "
                   "answers text/markdown as a download, `format=html` a standalone printable HTML "
                   "page (inline, with a CSP).",
    "content": {"text/markdown": {}, "text/html": {}},
    "headers": {"X-Bundle-Validation": {
        "description": "validated, unverified (JSON schemas missing) or unknown (built before the verdict was stored).",
        "schema": {"type": "string", "enum": list(BUNDLE_VALIDATION_VALUES)},
    }},
}})
def get_summary(job_id: str, format: str = Query("markdown", pattern="^(markdown|html)$")):
    """A readable synthesis of the report, faithful to the stored bundle and the review decisions
    (ADR-0114): identity/TLP/PAP, provenance, review state, what ships in the bundle, the proofs
    (quoted evidence) and the coverage limits. Built by pipeline/summary.py from the job row, the
    parsed bundle and the entities/relationships read with the same SHIPS/WITHHELD filters as every
    other reader — a pending row ships marked "pending — not reviewed", rejected and held rows are
    listed as not in the bundle, never as approved.

    `format=markdown` (default) answers `text/markdown` as an attachment named
    `<report>_summary.md`; `format=html` answers `text/html` inline (printable; the page carries a
    CSP header and meta tag).  The `X-Bundle-Validation` header carries Stage 5's verdict, and the
    summary states it too — an `unverified` or `unknown` bundle is displayed as such, never as
    validated.  404 when the job does not exist or has no bundle yet, 409 when Stage 5 refused the
    stored bundle (the same refusal as GET /{job_id}/bundle), 422 for a `format` other than
    markdown/html."""
    with get_conn() as conn:
        require_job(conn, job_id)
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row["bundle_json"]:
            raise HTTPException(404, "Bundle not yet available")
        if row["bundle_validation"] == "invalid":
            raise _bundle_refused(_stored_errors(row["bundle_validation_errors"]))
        try:
            bundle = json.loads(row["bundle_json"])
        except Exception as exc:
            raise HTTPException(500, "Bundle JSON is corrupted") from exc
        summary = collect_summary(conn, job_id, row, bundle, _stage_report(row["run_config_json"]))

    validation = row["bundle_validation"] or "unknown"
    if format == "html":
        return Response(render_html(summary), media_type="text/html; charset=utf-8",
                        headers={"Content-Security-Policy": _SUMMARY_CSP,
                                 "X-Bundle-Validation": validation})
    # `filename=` is ASCII (a header is latin-1, so a Unicode report name would
    # fail to encode — #922, ADR-0103); `filename*` (RFC 5987) carries the
    # report's own name, percent-encoded, for clients that read it.
    name = summary_filename(row["original_filename"], "markdown")
    ascii_name = summary_filename_ascii(row["original_filename"], "markdown")
    disposition = f'attachment; filename="{ascii_name}"'
    if name != ascii_name:
        disposition += f"; filename*=UTF-8''{quote(name, safe='')}"
    return Response(render_markdown(summary), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": disposition,
                             "X-Bundle-Validation": validation})


def _navigator_numeric_release(value: object) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value) else None


def _navigator_release(build_json: str | None) -> str | None:
    """Read the recorded ATT&CK release, including legacy jobs with no manifest."""
    try:
        value = json.loads(build_json) if build_json else None
    except ValueError:
        return None
    for key in ("manifest", "attack", "release"):
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return _navigator_numeric_release(value)


@lru_cache(maxsize=8)
def _navigator_track_index(directory: Path) -> dict:
    """Read a shipped index without switching the process's current ATT&CK track."""
    try:
        index = json.loads((directory / "mitre_index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "ATT&CK index unavailable") from exc
    if not isinstance(index, dict) or not all(isinstance(index.get(key), list) for key in ("tactics", "techniques")):
        raise HTTPException(503, "ATT&CK index unavailable")
    return index


def _navigator_domain_values(records: list[dict], domain: str, key: str) -> set[str]:
    return {record[key] for record in records if isinstance(record, dict) and record.get("domain") == domain
            and isinstance(record.get(key), str) and record[key]}


def _navigator_index(
    domain: str, current: attack_data.Release, recorded: str | None, *, on_demand: bool,
) -> tuple[set[str], set[str], bool]:
    track = None
    if not on_demand and recorded is not None:
        try:
            track = attack_data.release(recorded)
        except attack_data.UnknownAttackRelease:
            pass
    if track is not None and track != current:
        index = _navigator_track_index(track.directory)
        tactics, techniques = index["tactics"], index["techniques"]
    else:
        tactics, techniques = mitre_db.get_tactics(), mitre_db.get_techniques()
    valid_tactics = _navigator_domain_values(tactics, domain, "shortname")
    if not valid_tactics:
        raise HTTPException(503, "ATT&CK index unavailable")
    return valid_tactics, _navigator_domain_values(techniques, domain, "id"), not on_demand and track is None


@router.get("/{job_id}/navigator", responses={**_BUNDLE_REFUSED, 200: {
    "description": "ATT&CK Navigator layer (4.5) as a UTF-8 JSON attachment. A domain with no techniques "
                   "returns an empty layer.",
    "content": {"application/json": {}},
    "headers": {
        "Content-Disposition": {"schema": {"type": "string"}},
        "Cache-Control": {"schema": {"type": "string"}, "description": "no-store"},
        "X-Navigator-Techniques": {"schema": {"type": "integer"}, "description": "Scored technique entries."},
        "X-Navigator-Skipped": {"schema": {"type": "integer"}, "description": "Unusable attack-patterns."},
        "X-Navigator-Warning": {
            "schema": {"type": "string"},
            "description": "Comma-separated warnings: attack-release-unknown if no numeric ATT&CK release "
                           "is available; attack-index-mismatch if a stored export falls back to the running index.",
        },
    },
}, 400: {"description": "Unknown domain or export mode."},
   401: {"description": "Sign-in required."},
   404: {"description": "Job or bundle not found."},
   429: {"description": "Rate limit exceeded."},
   500: {"description": "Bundle JSON is corrupted."},
   503: {"description": "ATT&CK index unavailable."}})
@limiter.limit("10/minute")
def get_navigator(request: Request, job_id: str,
                  domain: str = Query(description="enterprise-attack, mobile-attack or ics-attack."),
                  mode: str | None = _MODE_PARAM) -> Response:
    """Download a Navigator layer for one ATT&CK domain from the served bundle."""
    if domain not in DOMAIN_CHAINS:
        raise HTTPException(400, f"Invalid Navigator domain {domain!r}. Valid: {list(DOMAIN_CHAINS)}")
    row, export_mode, built, _ = _select_bundle_export(job_id, mode)
    bundle, ledger, validation = _decode_bundle_export(row, built)
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise HTTPException(500, "Bundle JSON is corrupted")
    reports = [obj for obj in objects if isinstance(obj, dict) and obj.get("type") == "report"]
    # Per-object review status is already stamped at build time. The serving
    # pass only stamps Reports; ignore malformed report IDs and legacy ledgers.
    stampable = [report for report in reports if isinstance(report.get("id"), str)]
    if not isinstance(ledger, dict) or not isinstance(ledger.get("objects"), dict):
        ledger = None
    bundle_export.stamp_export_props({"objects": stampable}, mode=export_mode, verdict=validation, ledger=ledger)

    original_filename = row["original_filename"]
    report_name = reports[0].get("name") if reports else None
    if not isinstance(report_name, str) or not report_name:
        report_name = Path(original_filename or "").stem or "report"
    try:
        current = attack_data.current()
    except attack_data.UnknownAttackRelease as exc:
        raise HTTPException(503, "ATT&CK index unavailable") from exc
    on_demand = built is not None
    release = (_navigator_numeric_release(current.version) if on_demand
               else _navigator_release(row["bundle_build_json"]))
    valid_tactics, domain_techniques, index_mismatch = _navigator_index(domain, current, release, on_demand=on_demand)
    layer, counts = build_layer(
        bundle, domain, release, name=report_name, job_id=job_id,
        valid_tactics=valid_tactics, domain_techniques=domain_techniques,
    )

    suffix = f"_{domain}_layer.json"
    name = summary_filename(original_filename, "markdown").removesuffix("_summary.md") + suffix
    ascii_name = summary_filename_ascii(original_filename, "markdown").removesuffix("_summary.md") + suffix
    disposition = f'attachment; filename="{ascii_name}"'
    if name != ascii_name:
        disposition += f"; filename*=UTF-8''{quote(name, safe='')}"
    headers = {
        "Cache-Control": "no-store",
        "Content-Disposition": disposition,
        "X-Navigator-Techniques": str(counts["techniques"]),
        "X-Navigator-Skipped": str(counts["skipped"]),
    }
    warnings = []
    if release is None:
        warnings.append("attack-release-unknown")
    if index_mismatch:
        warnings.append("attack-index-mismatch")
    if warnings:
        headers["X-Navigator-Warning"] = ", ".join(warnings)
    # Preserve valid Unicode as UTF-8; only an unpaired surrogate in legacy JSON needs escaping.
    body = json.dumps(layer, ensure_ascii=False).encode("utf-8", errors="backslashreplace")
    return Response(body, media_type="application/json; charset=utf-8", headers=headers)


@router.get("/{job_id}/funnel", response_model=JobFunnel, response_model_exclude_unset=True)
def get_job_funnel(job_id: str):
    """The per-stage volumes of one report (ADR-0109): for each stage, its status, its
    output count and its removals by reason — computed from the stored stage report
    (ADR-0059) and the mapping ledger (ADR-0061), with no gold.  A brutal gap between
    two versions of the code is a regression signal.  Shown on the report page.

    404 when the job does not exist, or has no stage report yet."""
    from pipeline.funnel import audit_removals, stage_volumes

    with get_conn() as conn:
        row = conn.execute(
            "SELECT run_config_json, bundle_ledger_json FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
    if not row:
        raise HTTPException(404, "Job not found")
    stages = _stage_report(row["run_config_json"])
    if stages is None:
        raise HTTPException(404, "No stage report for this job")
    ledger = None
    if row["bundle_ledger_json"]:
        # Same answer as GET /bundle/ledger: a corrupt ledger is not a clean funnel.
        try:
            ledger = json.loads(row["bundle_ledger_json"])
        except Exception as exc:
            raise HTTPException(500, "Bundle ledger JSON is corrupted") from exc
        if not isinstance(ledger, dict):
            raise HTTPException(500, "Bundle ledger JSON is corrupted")
    return {"job_id": job_id, "stages": stage_volumes(stages, ledger),
            "removal_audit": audit_removals(stages, ledger)}
