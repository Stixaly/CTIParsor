"""Bring an exported bundle file back to what PostgreSQL holds (#1508).

A rebuild moves its file into place inside the transaction that stores the bundle
(ADR-0086), and a run writes its file before it stores its bundle.  A commit that
fails after the rename, a run cancelled or refused after its export, or a process
killed between the two leaves on disk a bundle that was never published.  The job
store is authoritative and the API serves nothing else, but the file must not stay.

`mark_publication` leaves a small mark in `output/` before the file is replaced: just
before the rename of a rebuild, while the transaction holds the job's row, and at the
start of a run.  A rebuild removes it once the commit is known to have passed.  Any
other one is settled by `settle_export`: at the end of the run, at once when a commit
failed, else at the next start of the API or a worker, or at the worker's next sweep.
Settling reads the row under its lock and rewrites or removes the file, so doing it
twice, or beside a live publication, changes nothing.
"""
from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

from api.db import get_conn, transaction
from api.logging_config import get_logger, one_line
from api.paths import output_dir
from pipeline.stage5_validation import ValidationResult, export_path, stage_export

logger = get_logger(__name__)

# Not *.json: whoever reads the exports with that pattern must not meet a mark.
MARK_RE = re.compile(r"\A\.ctiparsor-publish-[0-9a-f]{16}\.mark\Z")
_MARK_MAX_BYTES = 4096
# A sweep never waits longer than this for a row another transaction holds.
_LOCK_TIMEOUT = "2s"


def mark_publication(job_id: str, final: str) -> Path:
    """Record that `final` is about to be replaced by a bundle of `job_id` not yet committed.
    Call it with the job's row locked, or `processing` by this run.  An error leaves no mark:
    the caller publishes nothing."""
    folder = output_dir()
    folder.mkdir(parents=True, exist_ok=True)
    mark = folder / f".ctiparsor-publish-{secrets.token_hex(8)}.mark"
    fd = os.open(mark, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"job_id": job_id, "file": Path(final).name}, stream)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        mark.unlink(missing_ok=True)
        raise
    return mark


def _read_mark(mark: Path) -> tuple[str, str] | None:
    """(job id, file name) of a mark, or None when it is not one this module wrote whole."""
    if mark.is_symlink() or not mark.is_file() or mark.stat().st_size > _MARK_MAX_BYTES:
        return None
    try:
        data = json.loads(mark.read_text(encoding="utf-8"))
        job_id, name = data["job_id"], data["file"]
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(job_id, str) or not isinstance(name, str) or not job_id:
        return None
    ours = name.endswith((f"_{job_id}_bundle.json", f"_{job_id}_bundle_invalid.json"))
    return (job_id, name) if ours and Path(name).name == name else None


def settle_export(mark: Path) -> str:
    """Make the file `mark` names agree with the job store, then remove the mark.

    Returns what was done: "unchanged", "restored" (rewritten from the stored
    bundle), "removed" (the store has no such file: no bundle, another verdict, or
    a deleted job), "busy" (a run writes this job's file: the mark stays), or
    "dropped" (the mark is not readable: it was never finished, so no rename
    followed it).  Raises on a store or filesystem error, and the mark stays."""
    from api.routes.jobs import _report_name
    from api.worker import FINALIZE_REFUSED_STATUSES, bundle_output_path

    read = _read_mark(mark)
    if read is None:
        mark.unlink(missing_ok=True)
        return "dropped"
    job_id, name = read
    # The bundle that was not stored may have been of either verdict: both names are checked.
    base = name.removesuffix("_invalid.json").removesuffix(".json")
    names = [output_dir() / f"{base}.json", output_dir() / f"{base}_invalid.json"]
    # Every publication renames with this row locked, so the file cannot move under us.
    with get_conn() as conn, transaction(conn):
        conn.execute(f"SET LOCAL lock_timeout = '{_LOCK_TIMEOUT}'")
        row = conn.execute("SELECT original_filename, status, bundle_json, bundle_validation FROM jobs "
                           "WHERE id=? FOR UPDATE", (job_id,)).fetchone()
        if row is not None and row["status"] in FINALIZE_REFUSED_STATUSES:
            return "busy"             # a run exports its file before it stores its bundle
        done = "unchanged"
        expected = None
        if row is not None and row["bundle_json"]:
            verdict = ValidationResult(row["bundle_validation"] or "unverified")
            target = str(bundle_output_path(job_id, _report_name(row["original_filename"])))
            expected = Path(export_path(target, verdict))
            if not _holds(expected, row["bundle_json"]):
                tmp, final = stage_export(row["bundle_json"], target, verdict)
                try:
                    os.replace(tmp, final)
                finally:
                    Path(tmp).unlink(missing_ok=True)
                done = "restored"
        for path in names:
            if path != expected and os.path.lexists(path):
                path.unlink(missing_ok=True)
                done = "removed" if done == "unchanged" else done
    mark.unlink(missing_ok=True)
    return done


def _holds(path: Path, content: str) -> bool:
    try:
        return path.read_bytes() == content.encode("utf-8")
    except FileNotFoundError:
        return False


def settle_now(mark: Path) -> None:
    """`settle_export` for a publication that just raised, or a run that just ended.  Never
    raises: its error must not hide the first one, and the mark stays for the next sweep."""
    try:
        done = settle_export(mark)
    except Exception as exc:
        logger.error(f"[cleanup] export not checked against the stored bundle yet, the next sweep "
                     f"retries ({mark.name}): {type(exc).__name__}: {one_line(exc)}")
    else:
        if done in ("restored", "removed"):
            logger.warning(f"[cleanup] a bundle was not stored after its file was written: export {done}")


def settle_marked_exports() -> tuple[int, int]:
    """Settle every mark left in `output/`; returns (settled, still waiting).  Never
    raises: an error is logged and its mark waits for the next pass."""
    settled = waiting = 0
    try:
        marks = sorted(p for p in output_dir().iterdir() if MARK_RE.match(p.name))
    except FileNotFoundError:
        return 0, 0
    except OSError as exc:
        logger.error(f"[cleanup] could not list the export marks: {type(exc).__name__}: {one_line(exc.strerror)}")
        return 0, 0
    for mark in marks:
        try:
            done = settle_export(mark)
        except FileNotFoundError:
            continue                  # its publication, or another process, just settled it
        except Exception as exc:
            waiting += 1
            logger.error(f"[cleanup] could not settle {mark.name}: {type(exc).__name__}: {one_line(exc)}")
            continue
        if done == "busy":
            waiting += 1
            continue
        settled += 1
        logger.info(f"[cleanup] interrupted publication settled ({mark.name}): export {done}")
    return settled, waiting
