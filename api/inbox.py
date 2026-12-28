"""The drop folder: files deposited in a directory become reports (#693).

`python -m api.inbox --dir DIR` watches `DIR/incoming/` and creates one job per file, as an
upload would.  Nothing starts it by default.  How a file is taken, given back or refused is
in pipeline/inbox_drop.py; this module is what creates the job.

A crash never creates a second one: the job's id is computed from the file's content, so a
deposit that is tried again finds the job of the first try.  The source is in `uploads/`
before the row exists, and the row is written with its place in the queue in one transaction.
"""
from __future__ import annotations

import argparse
import errno
import os
import signal
import socket
import sys
import threading
import uuid
from hashlib import sha256
from pathlib import Path
from typing import Any

import psycopg
from fastapi import HTTPException

from api.auth import store
from api.auth.config import ROLE_RANK, AuthConfigError, auth_mode
from api.db import get_conn, reset_connections
from api.disk_space import refuse_if_disk_is_short, upload_min_free_mb
from api.logging_config import get_logger, one_line, setup_logging
from api.paths import uploads_dir
from api.routes._common import start_job, storable_text
from api.routes.upload import _MAX_BYTES, _MIME_READ_BYTES, SUPPORTED, check_content, clean_tlp
from pipeline.inbox_drop import (
    VALID_DEPOSIT_MODES,
    VALID_TLP_LEVELS,
    AlreadyImported,
    DepositReceipt,
    DepositRefused,
    EnqueueUnavailable,
    InboxConfig,
    InboxDropProcessor,
    InboxLayoutError,
    open_regular,
)
from pipeline.stage4_stix_mapping import tlp_default

logger = get_logger(__name__)

_JOB_IDS = uuid.UUID("5f0b2c1e-6f0e-4c0b-9a52-0d6f0a7c6930")     # never change it: a retry finds its job by this id


def job_id_for(digest: str) -> str:
    """The id of the job of the content whose SHA-256 is `digest`."""
    return str(uuid.uuid5(_JOB_IDS, digest))


def _is_stored(job_id: str) -> bool:
    try:
        return get_conn().execute("SELECT 1 FROM jobs WHERE id = ?", (job_id,)).fetchone() is not None
    except (psycopg.Error, RuntimeError) as exc:
        reset_connections()
        raise EnqueueUnavailable(f"the database does not answer ({type(exc).__name__})") from None


def owner_id(username: str | None) -> str | None:
    """The id of the account the reports belong to; None while authentication is off.

    Raises:
        AuthConfigError: no account is given while one is needed, or it cannot import reports.
    """
    if auth_mode() == "off":
        return None
    if not username:
        raise AuthConfigError("--user is required when authentication is on: the reports belong to that account")
    user = store.find_user(username)
    if user is None or user.disabled or ROLE_RANK[user.role] < ROLE_RANK["analyst"]:
        raise AuthConfigError("--user must name an enabled account with the role analyst or admin")
    return user.id


def _copy_source(claim: Path, dest: Path, digest: str) -> None:
    """Copy the deposit to `uploads/` under its final name, whole and on disk, or not at all."""
    dest.parent.resolve().mkdir(parents=True, exist_ok=True)
    part = dest.with_name(f".{uuid.uuid4().hex}.part")          # hidden: the worker finds a source by `<job id>.*`
    seen = sha256()
    try:
        with open_regular(claim) as source, part.open("xb") as target:
            while chunk := source.read(1024 * 1024):
                seen.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if seen.hexdigest() != digest:
            raise EnqueueUnavailable("the file changed while it was read: its producer still writes to it")
        os.replace(part, dest)
    finally:
        part.unlink(missing_ok=True)


def create_job(claim: Path, metadata: dict[str, Any], *, username: str | None = None) -> str:
    """Create the job of a deposit, or find the one a previous try created, and return its id."""
    digest, name = metadata["sha256"], metadata["original_name"]
    job_id = job_id_for(digest)
    if _is_stored(job_id):
        return job_id
    try:
        imported_by = owner_id(username)
    except AuthConfigError as exc:
        raise EnqueueUnavailable(str(exc)) from None
    except (psycopg.Error, RuntimeError) as exc:
        reset_connections()
        raise EnqueueUnavailable(f"the database does not answer ({type(exc).__name__})") from None

    try:
        storable_text(name)
    except ValueError as exc:
        raise DepositRefused("invalid_filename", f"Invalid file name: {exc}") from None
    suffix = Path(name).suffix.lower()
    dest = uploads_dir() / f"{job_id}{suffix}"
    try:
        with open_regular(claim) as handle:
            check_content(handle.read(_MIME_READ_BYTES), suffix)
        refuse_if_disk_is_short()
        _copy_source(claim, dest, digest)
        start_job(job_id, dest, name, clean_tlp(metadata["tlp"]), None, imported_by=imported_by,
                  source_sha256=digest, check_duplicate=True)
    except HTTPException as exc:
        if _is_stored(job_id):          # its COMMIT went through and the answer was lost, or another inbox was faster
            return job_id
        if exc.status_code == 409:
            dest.unlink(missing_ok=True)
            detail: Any = exc.detail
            raise AlreadyImported(detail["reports"][0]["id"]) from None
        if exc.status_code == 507:
            raise OSError(errno.ENOSPC, "not enough free space where uploads are stored") from None
        if exc.status_code >= 500:      # the source stays: the next try writes the same file
            raise EnqueueUnavailable(str(exc.detail)) from None
        raise DepositRefused("content_refused", str(exc.detail)) from None
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise
        raise EnqueueUnavailable(f"the file could not be copied ({type(exc).__name__}: {exc.strerror})") from None
    return job_id


def _log(receipt: DepositReceipt) -> None:
    if receipt.status == "skipped_partial":
        return
    level = logger.info if receipt.status in ("enqueued", "recovered") else logger.warning
    level("[inbox] %s: %s (%s) job=%s", receipt.status, one_line(receipt.filename), receipt.reason_code,
          receipt.job_id or "-")


class Inbox:
    """One drop folder, and what is said once about a file that waits."""

    def __init__(self, config: InboxConfig, username: str | None) -> None:
        self.processor = InboxDropProcessor(
            config, lambda claim, metadata: create_job(claim, metadata, username=username))
        self._waiting: set[tuple[str, str]] = set()

    def run_once(self) -> list[DepositReceipt]:
        """Give back what a crash left, then deal with each deposit."""
        receipts = [*self.processor.recover_stale_claims(), *self.processor.process_once()]
        waiting = set()
        for receipt in receipts:
            key = (receipt.filename, receipt.reason_code)
            if receipt.destination_path is None and receipt.status not in ("enqueued", "recovered"):
                waiting.add(key)
                if key in self._waiting:        # said at the pass that first met it
                    continue
            _log(receipt)
        self._waiting = waiting
        return receipts


def build_parser() -> argparse.ArgumentParser:
    """The command line of the drop folder."""
    parser = argparse.ArgumentParser(
        prog="python -m api.inbox", description="Create a report from each file deposited in DIR/incoming.")
    parser.add_argument("--dir", type=Path, required=True, help="the drop folder; its sub-folders are created")
    parser.add_argument("--user", help="the account the reports belong to (required when authentication is on)")
    parser.add_argument("--tlp", choices=sorted(VALID_TLP_LEVELS),
                        help="the marking of a file without a .tlp sidecar (default: the installation's, STIX_TLP)")
    parser.add_argument("--mode", choices=VALID_DEPOSIT_MODES, default="atomic_rename",
                        help="how a producer says that a file is complete (default: %(default)s)")
    parser.add_argument("--poll", type=float, default=10.0, metavar="S",
                        help="seconds between two passes (default: 10)")
    parser.add_argument("--stale", type=float, default=300.0, metavar="S",
                        help="age after which the file of a stopped process is given back (default: 300)")
    parser.add_argument("--alive-file", type=Path, help="touched at each pass, for a health check")
    parser.add_argument("--once", action="store_true", help="one pass, then exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Watch the drop folder until SIGTERM or SIGINT."""
    setup_logging()
    args = build_parser().parse_args(argv)
    # This process only creates jobs: no pipeline runs in it, whatever .env says.
    os.environ["CTIPARSOR_ROLE"] = "api"
    try:
        if args.poll <= 0:
            raise ValueError("--poll must be positive")
        owner_id(args.user)
        inbox = Inbox(InboxConfig(
            root_dir=args.dir, worker_id=f"{socket.gethostname()}-{os.getpid()}", deposit_mode=args.mode,
            allowed_extensions=frozenset(SUPPORTED), max_file_bytes=_MAX_BYTES,
            min_free_bytes=upload_min_free_mb() * 1024 * 1024, default_tlp=args.tlp or f"TLP:{tlp_default()}",
            claim_stale_seconds=args.stale), args.user)
        inbox.processor.layout.check_same_filesystem()
        uploads_dir().resolve().mkdir(parents=True, exist_ok=True)      # in the image, a link into a volume
    except (ValueError, OSError, RuntimeError, AuthConfigError, InboxLayoutError, psycopg.Error) as exc:
        print(f"inbox: {exc}", file=sys.stderr)
        return 2

    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    logger.info("[inbox] watching %s", inbox.processor.layout.incoming)
    while True:
        try:
            inbox.run_once()
        except Exception as exc:            # one pass must not end the service; a claim is given back later
            logger.error("[inbox] this pass stopped: %s", type(exc).__name__, exc_info=args.once)
            if args.once:
                return 1
        else:
            if args.alive_file is not None:
                args.alive_file.touch()
        if args.once or stop.wait(args.poll):
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
