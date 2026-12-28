"""Atomic drop-folder inbox and quarantine contract (#693).

Implements a stdlib-only, crash-safe ingestion drop folder with two explicit
deposit protocols (``atomic_rename`` and ``ready_marker``), multi-worker
atomic claiming via :func:`os.replace`, inter-process SHA-256 deduplication
backed by ``fcntl.flock``, strict TLP sidecar validation, hostile-file and
symlink refusal, disk-full deferral, and stale-claim crash recovery.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

logger = logging.getLogger(__name__)

INBOX_SCHEMA_VERSION = "ctiparsor-inbox-drop/1"
DEFAULT_ALLOWED_EXTENSIONS = frozenset(
    {".pdf", ".docx", ".pptx", ".xlsx", ".csv", ".html", ".htm", ".txt", ".md"}
)
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MIN_FREE_BYTES = 64 * 1024 * 1024
DEFAULT_PARTIAL_SUFFIXES = (".part", ".tmp", ".uploading", ".inprogress")
VALID_TLP_LEVELS = frozenset(
    {"TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"}
)
VALID_DEPOSIT_MODES = ("atomic_rename", "ready_marker")
VALID_RECEIPT_STATUSES = frozenset(
    {
        "enqueued",
        "duplicate",
        "rejected",
        "skipped_partial",
        "deferred_disk_full",
        "deferred",
        "recovered",
    }
)

_SIDECAR_SUFFIXES = (".ready", ".reason.json", ".meta.json", ".tlp")
_MAX_TLP_SIDECAR_BYTES = 64
_HASH_CHUNK_BYTES = 65536
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_META_SUFFIX = ".meta.json"

DiskUsageFn = Callable[[Path], shutil._ntuple_diskusage]
ClockFn = Callable[[], float]
EnqueueFn = Callable[[Path, dict[str, Any]], str]


def _format_utc(epoch: float) -> str:
    """Format an epoch timestamp as an ISO-8601 UTC string."""
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _has_control_chars(value: str) -> bool:
    """Return True if ``value`` contains NUL or ASCII control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_unsafe_filename(name: str) -> bool:
    """Return True if a directory entry name violates safe filename rules."""
    if not name or name in {".", ".."}:
        return True
    if "/" in name or "\\" in name or ".." in name:
        return True
    return _has_control_chars(name)


def _is_sidecar_name(name: str) -> bool:
    """Return True if ``name`` ends with a reserved drop-folder sidecar suffix."""
    lower = name.lower()
    return lower.endswith(_SIDECAR_SUFFIXES)


def _is_partial_suffix(name: str) -> bool:
    """Return True if ``name`` ends with a known temporary/partial upload suffix."""
    lower = name.lower()
    return lower.endswith(DEFAULT_PARTIAL_SUFFIXES)


def _safe_token(raw: str, *, fallback: str = "file", max_len: int = 64) -> str:
    """Sanitize an identifier or stem for use inside processing claim filenames."""
    cleaned = _SAFE_NAME_RE.sub("_", raw).strip("._-")
    if not cleaned:
        return fallback
    return cleaned[:max_len]


def _normalize_extensions(extensions: frozenset[str]) -> frozenset[str]:
    """Normalize allowed extensions to lowercase strings with a leading dot."""
    normalized: set[str] = set()
    for ext in extensions:
        item = ext.strip().lower()
        if not item:
            continue
        if not item.startswith("."):
            item = f".{item}"
        normalized.add(item)
    return frozenset(normalized)


def open_regular(path: Path) -> BinaryIO:
    """Open a deposited file for reading.  Never through a link, and never a pipe or
    a device: the entry may have been swapped since it was looked at, so the check is
    made on what is open.  Raises OSError (ELOOP for a link)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.ELOOP, "not a regular file", str(path))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _sha256_file(path: Path) -> str:
    """Compute the SHA-256 hex digest of a regular file using 64 KiB chunks."""
    digest = hashlib.sha256()
    with open_regular(path) as handle:
        while True:
            chunk = handle.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _unique_dest_path(target_dir: Path, filename: str) -> Path:
    """Return a non-clobbering path inside ``target_dir`` without following symlinks."""
    candidate = target_dir / filename
    if not os.path.lexists(candidate):
        return candidate
    suffix = Path(filename).suffix
    stem = filename[: -len(suffix)] if suffix else filename
    counter = 2
    while True:
        alt = target_dir / f"{stem}.{counter}{suffix}"
        if not os.path.lexists(alt):
            return alt
        counter += 1


def _atomic_write_json(target_path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON to ``target_path`` via a sibling temp file and fsync."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_path.parent,
            prefix=".",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError as cleanup_err:
                _ = cleanup_err
        raise


def _read_json_file(path: Path) -> dict[str, Any]:
    """Read and parse a JSON object file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return raw


def _remove_file_if_present(path: Path) -> None:
    """Remove a single sidecar file if it exists, ignoring ``FileNotFoundError``."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        return
    try:
        path.unlink()
    except FileNotFoundError:
        return


def append_json_line(path: Path, record: dict[str, Any]) -> None:
    """Append one JSON line and fsync it.  A line a crash cut short is ended first, so
    that it does not swallow this one (#1662)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        if handle.seek(0, os.SEEK_END) > 0:
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) != b"\n":
                handle.write(b"\n")
        handle.write(json.dumps(record, sort_keys=True).encode("utf-8") + b"\n")
        handle.flush()
        os.fsync(handle.fileno())


@contextmanager
def _file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive inter-process ``fcntl.flock`` lock on ``lock_path``."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


@contextmanager
def _claim_lock(claim_path: Path) -> Iterator[bool]:
    """Hold the claimed file itself: yields False when another process does, or when it is gone.
    The kernel drops the lock with the process, so a held one means a worker that is alive."""
    try:
        fd = os.open(claim_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as err:
        # Unreadable, or a link: nobody can hold it, so nothing says that it is in use.
        yield err.errno != errno.ENOENT
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        # Taken from a process that has just moved the file: the path no longer leads to it.
        yield os.path.lexists(claim_path)
    finally:
        os.close(fd)


# What os.link answers on a filesystem without hard links (EPERM on FAT).
_NO_HARD_LINK_ERRNOS = frozenset({errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS})


class DepositRefused(Exception):
    """Raised by `enqueue_fn`: this file will never be accepted.  It goes to `rejected/`."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail


class AlreadyImported(Exception):
    """Raised by `enqueue_fn`: the application holds this content, received another way."""

    def __init__(self, job_id: str) -> None:
        super().__init__(job_id)
        self.job_id = job_id


class EnqueueUnavailable(Exception):
    """Raised by `enqueue_fn`: not now.  The file goes back to `incoming/`."""


class InboxLayoutError(RuntimeError):
    """The inbox directories cannot be used together (#1668)."""


@dataclass(frozen=True)
class InboxLayout:
    """Filesystem layout for the atomic drop-folder inbox and quarantine."""

    root_dir: Path

    @property
    def incoming(self) -> Path:
        """Directory where external producers deposit files atomically."""
        return self.root_dir / "incoming"

    @property
    def processing(self) -> Path:
        """Directory holding claimed files and their ``.meta.json`` journals."""
        return self.root_dir / "processing"

    @property
    def done(self) -> Path:
        """Directory holding files successfully handed off to ``enqueue_fn``."""
        return self.root_dir / "done"

    @property
    def rejected(self) -> Path:
        """Quarantine directory holding refused files and ``.reason.json`` sidecars."""
        return self.root_dir / "rejected"

    @property
    def state(self) -> Path:
        """Directory holding deduplication ledger state and lock files."""
        return self.root_dir / "state"

    @property
    def ledger_path(self) -> Path:
        """Append-only JSONL ledger mapping SHA-256 digests to durable job IDs."""
        return self.state / "ledger.jsonl"

    @property
    def ledger_lock_path(self) -> Path:
        """Lock file guarding concurrent ledger checks, enqueues, and appends."""
        return self.state / "ledger.lock"

    @property
    def destinations_lock_path(self) -> Path:
        """Lock file held while a destination name is chosen and taken.  Always the last
        lock taken: a caller may already hold the ledger's."""
        return self.state / "destinations.lock"

    def ensure_dirs(self) -> None:
        """Create all required inbox subdirectories safely with ``exist_ok=True``."""
        for directory in (self.incoming, self.processing, self.done, self.rejected, self.state):
            directory.mkdir(parents=True, exist_ok=True)

    def check_same_filesystem(self) -> None:
        """Refuse a layout an atomic rename cannot cross.

        Raises:
            InboxLayoutError: when a directory is on another filesystem than ``processing/``.
        """
        device = os.stat(self.processing).st_dev
        apart = [d.name for d in (self.incoming, self.done, self.rejected) if os.stat(d).st_dev != device]
        if apart:
            raise InboxLayoutError(
                f"{', '.join(apart)} and processing are on different filesystems: files cannot be "
                f"moved between them atomically. Keep every directory of {self.root_dir} on one.")

    def to_dict(self) -> dict[str, str]:
        """Serialize the resolved directory layout paths to a JSON-friendly dict."""
        return {
            "root_dir": str(self.root_dir),
            "incoming": str(self.incoming),
            "processing": str(self.processing),
            "done": str(self.done),
            "rejected": str(self.rejected),
            "state": str(self.state),
            "ledger_path": str(self.ledger_path),
            "ledger_lock_path": str(self.ledger_lock_path),
            "destinations_lock_path": str(self.destinations_lock_path),
        }


@dataclass(frozen=True)
class InboxConfig:
    """Validated runtime configuration for :class:`InboxDropProcessor`."""

    root_dir: Path
    worker_id: str
    deposit_mode: str = "atomic_rename"
    allowed_extensions: frozenset[str] = DEFAULT_ALLOWED_EXTENSIONS
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES
    default_tlp: str = "TLP:AMBER"
    actor_identity: str = "inbox-drop"
    recursive: bool = False
    claim_stale_seconds: float = 300.0

    def __post_init__(self) -> None:
        """Validate configuration invariants and normalize canonical fields."""
        root = Path(self.root_dir)
        worker_id = self.worker_id.strip()
        actor_identity = self.actor_identity.strip()
        default_tlp = self.default_tlp.strip().upper()
        extensions = _normalize_extensions(frozenset(self.allowed_extensions))

        if not worker_id or _has_control_chars(worker_id) or "/" in worker_id or "\\" in worker_id:
            raise ValueError("worker_id must be a non-empty identifier without path separators or control chars")
        if not actor_identity or _has_control_chars(actor_identity):
            raise ValueError("actor_identity must be non-empty without control chars")
        if default_tlp not in VALID_TLP_LEVELS:
            raise ValueError(f"Invalid default_tlp {self.default_tlp!r}; expected one of {sorted(VALID_TLP_LEVELS)}")
        if self.deposit_mode not in VALID_DEPOSIT_MODES:
            raise ValueError(f"Invalid deposit_mode {self.deposit_mode!r}; expected one of {list(VALID_DEPOSIT_MODES)}")
        if self.max_file_bytes < 0:
            raise ValueError("max_file_bytes must be non-negative")
        if self.min_free_bytes < 0:
            raise ValueError("min_free_bytes must be non-negative")
        if self.claim_stale_seconds <= 0:
            raise ValueError("claim_stale_seconds must be positive")

        object.__setattr__(self, "root_dir", root)
        object.__setattr__(self, "worker_id", worker_id)
        object.__setattr__(self, "actor_identity", actor_identity)
        object.__setattr__(self, "default_tlp", default_tlp)
        object.__setattr__(self, "allowed_extensions", extensions)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the configuration to a JSON-friendly dictionary."""
        return {
            "schema_version": INBOX_SCHEMA_VERSION,
            "root_dir": str(self.root_dir),
            "worker_id": self.worker_id,
            "deposit_mode": self.deposit_mode,
            "allowed_extensions": sorted(self.allowed_extensions),
            "max_file_bytes": self.max_file_bytes,
            "min_free_bytes": self.min_free_bytes,
            "default_tlp": self.default_tlp,
            "actor_identity": self.actor_identity,
            "recursive": self.recursive,
            "claim_stale_seconds": self.claim_stale_seconds,
        }


@dataclass(frozen=True)
class DepositReceipt:
    """Immutable outcome record for one drop-folder entry or recovery action."""

    filename: str
    status: str
    reason_code: str
    sha256: str | None
    size_bytes: int | None
    actor_identity: str
    tlp: str
    job_id: str | None
    source_path: str
    destination_path: str | None
    worker_id: str
    processed_at: str

    def __post_init__(self) -> None:
        """Ensure ``status`` belongs to the documented receipt status enum."""
        if self.status not in VALID_RECEIPT_STATUSES:
            raise ValueError(f"Invalid status {self.status!r}; expected one of {sorted(VALID_RECEIPT_STATUSES)}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this deposit receipt to a JSON-friendly dictionary."""
        return {
            "schema_version": INBOX_SCHEMA_VERSION,
            "filename": self.filename,
            "status": self.status,
            "reason_code": self.reason_code,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "actor_identity": self.actor_identity,
            "tlp": self.tlp,
            "job_id": self.job_id,
            "source_path": self.source_path,
            "destination_path": self.destination_path,
            "worker_id": self.worker_id,
            "processed_at": self.processed_at,
        }


class InboxDropProcessor:
    """Process an atomic drop-folder inbox into durable enqueue handoffs."""

    def __init__(
        self,
        config: InboxConfig,
        enqueue_fn: EnqueueFn,
        *,
        disk_usage_fn: DiskUsageFn = shutil.disk_usage,
        clock_fn: ClockFn = time.time,
    ) -> None:
        """Initialize the processor with config, enqueue hook, and test seams."""
        self.config = config
        self.enqueue_fn = enqueue_fn
        self.disk_usage_fn = disk_usage_fn
        self.clock_fn = clock_fn
        self.layout = InboxLayout(config.root_dir)
        self.layout.ensure_dirs()

    def _now(self) -> tuple[float, str]:
        epoch = float(self.clock_fn())
        return epoch, _format_utc(epoch)

    def _make_receipt(
        self,
        *,
        filename: str,
        status: str,
        reason_code: str,
        source_path: Path,
        destination_path: Path | None = None,
        sha256: str | None = None,
        size_bytes: int | None = None,
        tlp: str | None = None,
        job_id: str | None = None,
    ) -> DepositReceipt:
        _, now_iso = self._now()
        return DepositReceipt(
            filename=filename,
            status=status,
            reason_code=reason_code,
            sha256=sha256,
            size_bytes=size_bytes,
            actor_identity=self.config.actor_identity,
            tlp=tlp or self.config.default_tlp,
            job_id=job_id,
            source_path=str(source_path),
            destination_path=str(destination_path) if destination_path is not None else None,
            worker_id=self.config.worker_id,
            processed_at=now_iso,
        )

    def _has_disk_space(self) -> bool:
        usage = self.disk_usage_fn(self.config.root_dir)
        return usage.free >= self.config.min_free_bytes

    def _load_ledger_map(self) -> dict[str, str]:
        if not self.layout.ledger_path.exists():
            return {}
        seen: dict[str, str] = {}
        with self.layout.ledger_path.open("r", encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except ValueError:
                    # A crash during a write leaves one: its file counts as not seen yet (#1662).
                    logger.warning("[inbox] ledger line %d is unreadable and ignored: the file it "
                                   "recorded may be enqueued again", number)
                    continue
                if not isinstance(record, dict):
                    continue
                digest = record.get("sha256")
                job_id = record.get("job_id")
                if isinstance(digest, str) and isinstance(job_id, str) and job_id:
                    seen[digest] = job_id
        return seen

    def _append_ledger(self, record: dict[str, Any]) -> None:
        append_json_line(self.layout.ledger_path, record)

    def _move_into(self, source: Path, target_dir: Path, filename: str) -> Path:
        """Move ``source`` under a name that is free in ``target_dir``, and return its path.
        Two workers with a file of the same name each get their own (#1658)."""
        with _file_lock(self.layout.destinations_lock_path):
            dest = _unique_dest_path(target_dir, filename)
            os.replace(source, dest)
            return dest

    def _write_reason_sidecar(
        self,
        dest_path: Path,
        receipt: DepositReceipt,
        *,
        detail: str,
        prior_job_id: str | None = None,
    ) -> None:
        reason_path = dest_path.with_name(f"{dest_path.name}.reason.json")
        payload: dict[str, Any] = receipt.to_dict()
        payload["detail"] = detail
        if prior_job_id is not None:
            payload["prior_job_id"] = prior_job_id
        _atomic_write_json(reason_path, payload)

    def _quarantine_entry(
        self,
        *,
        entry_path: Path,
        filename: str,
        status: str,
        reason_code: str,
        detail: str,
        sha256: str | None = None,
        size_bytes: int | None = None,
        tlp: str | None = None,
        job_id: str | None = None,
        prior_job_id: str | None = None,
        move_entry: bool = True,
        cleanup_paths: tuple[Path, ...] = (),
        dry_run: bool = False,
    ) -> DepositReceipt | None:
        if dry_run:
            return self._make_receipt(
                filename=filename,
                status=status,
                reason_code=reason_code,
                source_path=entry_path,
                sha256=sha256,
                size_bytes=size_bytes,
                tlp=tlp,
                job_id=job_id,
            )

        if not self._has_disk_space():
            return self._make_receipt(
                filename=filename,
                status="deferred_disk_full",
                reason_code="insufficient_disk_space",
                source_path=entry_path,
                sha256=sha256,
                size_bytes=size_bytes,
                tlp=tlp,
            )

        safe_name = _safe_token(filename, fallback="rejected_item", max_len=120)
        dest_name = filename if not _is_unsafe_filename(filename) else safe_name
        dest_path = _unique_dest_path(self.layout.rejected, dest_name)

        try:
            if move_entry:
                try:
                    dest_path = self._move_into(entry_path, self.layout.rejected, dest_name)
                except OSError as err:
                    if err.errno != errno.EXDEV:
                        raise
                    # A sub-folder mounted from elsewhere: say why, and leave the file where it is.
                    move_entry, cleanup_paths = False, ()
                    detail += "; left in place, it is on another filesystem"
            receipt = self._make_receipt(
                filename=filename,
                status=status,
                reason_code=reason_code,
                source_path=entry_path,
                destination_path=dest_path if move_entry else None,
                sha256=sha256,
                size_bytes=size_bytes,
                tlp=tlp,
                job_id=job_id,
            )
            try:
                self._write_reason_sidecar(dest_path, receipt, detail=detail, prior_job_id=prior_job_id)
            except OSError as err:
                if err.errno != errno.ENOSPC or not move_entry:
                    raise
                logger.warning("[inbox] disk full: no reason file for %s (%s)", dest_path.name, reason_code)
        except FileNotFoundError:
            return None
        except OSError as err:
            if err.errno == errno.ENOSPC:
                return self._make_receipt(
                    filename=filename,
                    status="deferred_disk_full",
                    reason_code="enospc",
                    source_path=entry_path,
                    sha256=sha256,
                    size_bytes=size_bytes,
                    tlp=tlp,
                )
            raise

        for sidecar in cleanup_paths:
            _remove_file_if_present(sidecar)
        return receipt

    def _read_tlp_sidecar(self, tlp_path: Path) -> tuple[str | None, str | None]:
        """Validate optional per-file ``.tlp`` sidecar strictly.

        Returns ``(tlp_value, error_detail)``. When no sidecar exists, returns
        ``(None, None)``.
        """
        try:
            st = os.lstat(tlp_path)
        except FileNotFoundError:
            return None, None
        if stat.S_ISLNK(st.st_mode):
            return None, "TLP sidecar must not be a symlink"
        if not stat.S_ISREG(st.st_mode):
            return None, "TLP sidecar must be a regular file"
        if st.st_size > _MAX_TLP_SIDECAR_BYTES:
            return None, f"TLP sidecar exceeds {_MAX_TLP_SIDECAR_BYTES} bytes"
        try:
            with open_regular(tlp_path) as handle:
                raw = handle.read(_MAX_TLP_SIDECAR_BYTES + 1).decode("utf-8").strip().upper()
        except FileNotFoundError:
            return None, None
        except OSError:
            return None, "TLP sidecar must be a readable regular file"
        except UnicodeDecodeError:
            return None, "TLP sidecar is not valid UTF-8"
        if raw not in VALID_TLP_LEVELS:
            return None, f"Invalid TLP value {raw!r}"
        return raw, None

    def _check_ready_marker(self, ready_path: Path) -> str | None:
        """Check ``<filename>.ready`` marker in ``ready_marker`` mode.

        Returns ``None`` when valid and present, or a reason code string when
        missing or invalid.
        """
        try:
            st = os.lstat(ready_path)
        except FileNotFoundError:
            return "missing_ready_marker"
        if stat.S_ISLNK(st.st_mode):
            return "symlink_refused"
        if not stat.S_ISREG(st.st_mode):
            return "invalid_ready_marker"
        return None

    def _iter_incoming_entries(self, base_dir: Path) -> list[Path]:
        """List incoming entries deterministically without following symlinks."""
        entries: list[Path] = []
        for name in sorted(os.listdir(base_dir)):
            path = base_dir / name
            entries.append(path)
            if self.config.recursive and not _is_unsafe_filename(name):
                try:
                    st = os.lstat(path)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                    entries.extend(self._iter_incoming_entries(path))
        return entries

    def _build_claim_path(self, filename: str) -> Path:
        suffix = Path(filename).suffix.lower()
        stem = _safe_token(Path(filename).stem, fallback="file", max_len=64)
        worker_safe = _safe_token(self.config.worker_id, fallback="worker", max_len=32)
        token = uuid.uuid4().hex[:12]
        return self.layout.processing / f"{stem}.{worker_safe}.{token}.claim{suffix}"

    def _restore_claim_to_incoming(self, claim_path: Path, original_name: str,
                                   meta: dict[str, Any] | None = None) -> Path:
        """Give a claimed file back.  A producer may deposit the same name meanwhile, without
        our lock: a hard link fails on a name that is taken, where a rename overwrites it.

        Under another name the file gets its own sidecars, before it appears: its marking
        must not become the default one, nor its ready marker be missing.  That name is
        unique, so they are never those of a producer's file."""
        with _file_lock(self.layout.destinations_lock_path):
            first = self.layout.incoming / original_name
            try:
                if os.path.samestat(os.lstat(first), os.lstat(claim_path)):     # a crash cut a give-back short
                    claim_path.unlink()
                    return first
            except FileNotFoundError as err:
                if not os.path.lexists(claim_path):
                    raise err
            while True:
                dest = _unique_dest_path(self.layout.incoming, original_name)
                if meta is not None and dest.name != original_name:
                    dest = first.with_name(f"{first.stem}.{uuid.uuid4().hex[:12]}{first.suffix}")
                    if meta.get("tlp_sidecar_name"):
                        dest.with_name(f"{dest.name}.tlp").write_text(f"{meta['tlp']}\n", encoding="utf-8")
                    if meta.get("ready_marker_name"):
                        dest.with_name(f"{dest.name}.ready").touch()
                try:
                    os.link(claim_path, dest, follow_symlinks=False)
                except FileExistsError:
                    continue
                except (OSError, NotImplementedError) as err:
                    if isinstance(err, OSError) and err.errno not in _NO_HARD_LINK_ERRNOS:
                        raise
                    os.replace(claim_path, dest)
                    return dest
                claim_path.unlink()
                return dest

    def _remove_old_sidecars(self, meta: dict[str, Any], claimed_epoch: float) -> None:
        """Remove the sidecars of an enqueued deposit that a crash left in `incoming/`, where the
        next file of that name would take them.  Those of a new deposit are kept: written after
        the claim, or standing beside a file."""
        original = meta.get("original_name")
        if not isinstance(original, str) or _is_unsafe_filename(original):
            return
        if os.path.lexists(self.layout.incoming / original):
            return
        for key in ("ready_marker_name", "tlp_sidecar_name"):
            name = meta.get(key)
            if not isinstance(name, str) or _is_unsafe_filename(name):
                continue
            sidecar = self.layout.incoming / name
            try:
                if os.lstat(sidecar).st_mtime > claimed_epoch:
                    continue
            except FileNotFoundError:
                continue
            _remove_file_if_present(sidecar)

    def _process_entry(self, entry_path: Path, *, dry_run: bool) -> DepositReceipt | None:
        entry_name = entry_path.name
        if _is_sidecar_name(entry_name):
            return None

        if _is_unsafe_filename(entry_name):
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="unsafe_filename",
                detail="Filename contains path separators, '..', NUL, or control characters",
                move_entry=False,
                dry_run=dry_run,
            )

        try:
            st = os.lstat(entry_path)
        except FileNotFoundError:
            return None

        if stat.S_ISLNK(st.st_mode):
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="symlink_refused",
                detail="Symlinks are refused without reading or touching their targets",
                move_entry=True,
                dry_run=dry_run,
            )

        if stat.S_ISDIR(st.st_mode):
            if self.config.recursive:
                return None
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="subdirectory_not_allowed",
                detail="Subdirectories are rejected when recursive mode is disabled",
                move_entry=False,
                dry_run=dry_run,
            )

        if not stat.S_ISREG(st.st_mode):
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="non_regular_file",
                detail="Non-regular files (FIFOs, sockets, device nodes) are refused without opening",
                move_entry=True,
                dry_run=dry_run,
            )

        if entry_name.startswith("."):
            return self._make_receipt(
                filename=entry_name,
                status="skipped_partial",
                reason_code="hidden_file",
                source_path=entry_path,
                size_bytes=st.st_size,
            )

        if _is_partial_suffix(entry_name):
            return self._make_receipt(
                filename=entry_name,
                status="skipped_partial",
                reason_code="partial_suffix",
                source_path=entry_path,
                size_bytes=st.st_size,
            )

        ready_path = entry_path.with_name(f"{entry_name}.ready")
        ready_marker_name: str | None = None
        if self.config.deposit_mode == "ready_marker":
            marker_issue = self._check_ready_marker(ready_path)
            if marker_issue == "missing_ready_marker":
                return self._make_receipt(
                    filename=entry_name,
                    status="skipped_partial",
                    reason_code="missing_ready_marker",
                    source_path=entry_path,
                    size_bytes=st.st_size,
                )
            if marker_issue is not None:
                return self._quarantine_entry(
                    entry_path=entry_path,
                    filename=entry_name,
                    status="rejected",
                    reason_code=marker_issue,
                    detail=f"Ready marker failed validation: {marker_issue}",
                    size_bytes=st.st_size,
                    move_entry=True,
                    dry_run=dry_run,
                )
            ready_marker_name = ready_path.name

        if not self._has_disk_space():
            return self._make_receipt(
                filename=entry_name,
                status="deferred_disk_full",
                reason_code="insufficient_disk_space",
                source_path=entry_path,
                size_bytes=st.st_size,
            )

        ext = Path(entry_name).suffix.lower()
        tlp_path = entry_path.with_name(f"{entry_name}.tlp")
        cleanup_sidecars = tuple(p for p in (ready_path, tlp_path) if os.path.lexists(p))

        if ext not in self.config.allowed_extensions:
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="disallowed_extension",
                detail=f"Extension {ext or '<none>'} is not in allowed_extensions",
                size_bytes=st.st_size,
                cleanup_paths=cleanup_sidecars,
                dry_run=dry_run,
            )

        if st.st_size == 0:
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="empty_file",
                detail="Zero-byte files are rejected",
                size_bytes=0,
                cleanup_paths=cleanup_sidecars,
                dry_run=dry_run,
            )

        if st.st_size > self.config.max_file_bytes:
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="file_too_large",
                detail=f"File size {st.st_size} exceeds max_file_bytes {self.config.max_file_bytes}",
                size_bytes=st.st_size,
                cleanup_paths=cleanup_sidecars,
                dry_run=dry_run,
            )

        tlp_override, tlp_error = self._read_tlp_sidecar(tlp_path)
        if tlp_error is not None:
            return self._quarantine_entry(
                entry_path=entry_path,
                filename=entry_name,
                status="rejected",
                reason_code="invalid_tlp_sidecar",
                detail=tlp_error,
                size_bytes=st.st_size,
                cleanup_paths=(ready_path,) if ready_marker_name else (),
                dry_run=dry_run,
            )
        tlp_value = tlp_override or self.config.default_tlp
        tlp_sidecar_name = tlp_path.name if tlp_override is not None else None

        if dry_run:
            digest = _sha256_file(entry_path)
            prior_job_id = self._load_ledger_map().get(digest)
            if prior_job_id is not None:
                return self._make_receipt(
                    filename=entry_name,
                    status="duplicate",
                    reason_code="duplicate_content",
                    source_path=entry_path,
                    sha256=digest,
                    size_bytes=st.st_size,
                    tlp=tlp_value,
                    job_id=prior_job_id,
                )
            return self._make_receipt(
                filename=entry_name,
                status="enqueued",
                reason_code="dry_run_ready",
                source_path=entry_path,
                sha256=digest,
                size_bytes=st.st_size,
                tlp=tlp_value,
            )

        return self._claim_and_process(
            entry_path=entry_path,
            entry_name=entry_name,
            tlp_value=tlp_value,
            ready_marker_name=ready_marker_name,
            tlp_sidecar_name=tlp_sidecar_name,
        )

    def _claim_and_process(
        self,
        *,
        entry_path: Path,
        entry_name: str,
        tlp_value: str,
        ready_marker_name: str | None,
        tlp_sidecar_name: str | None,
    ) -> DepositReceipt | None:
        claim_path = self._build_claim_path(entry_name)
        meta_path = claim_path.with_name(f"{claim_path.name}{_META_SUFFIX}")
        ready_path = entry_path.with_name(ready_marker_name) if ready_marker_name else None
        tlp_path = entry_path.with_name(tlp_sidecar_name) if tlp_sidecar_name else None
        cleanup_sidecars = tuple(p for p in (ready_path, tlp_path) if p is not None)

        # The journal comes first: a crash right after the move then leaves a claim that
        # `recover_stale_claims` finds, with its name and its marking (#693).
        claimed_epoch, claimed_iso = self._now()
        meta: dict[str, Any] = {
            "schema_version": INBOX_SCHEMA_VERSION,
            "original_name": entry_name,
            "claim_filename": claim_path.name,
            "worker_id": self.config.worker_id,
            "claimed_at": claimed_iso,
            "claimed_at_epoch": claimed_epoch,
            "actor_identity": self.config.actor_identity,
            "tlp": tlp_value,
            "sha256": None,
            "size_bytes": None,
            "enqueued_job_id": None,
            "ready_marker_name": ready_marker_name,
            "tlp_sidecar_name": tlp_sidecar_name,
            "source_path": str(entry_path),
        }
        try:
            _atomic_write_json(meta_path, meta)
        except OSError as err:
            if err.errno != errno.ENOSPC:
                raise
            return self._make_receipt(
                filename=entry_name,
                status="deferred_disk_full",
                reason_code="enospc",
                source_path=entry_path,
                tlp=tlp_value,
            )

        try:
            os.replace(entry_path, claim_path)
        except FileNotFoundError:
            _remove_file_if_present(meta_path)
            return None
        except OSError as err:
            _remove_file_if_present(meta_path)
            if err.errno == errno.ENOSPC:
                return self._make_receipt(
                    filename=entry_name,
                    status="deferred_disk_full",
                    reason_code="enospc",
                    source_path=entry_path,
                    tlp=tlp_value,
                )
            if err.errno == errno.EXDEV:
                return self._quarantine_entry(
                    entry_path=entry_path,
                    filename=entry_name,
                    status="rejected",
                    reason_code="cross_filesystem",
                    detail="The file is on another filesystem than processing/: it cannot be claimed atomically",
                    tlp=tlp_value,
                    move_entry=False,
                )
            raise

        with _claim_lock(claim_path):       # `recover_stale_claims` leaves it alone, however long this takes
            return self._process_claim(
                entry_path=entry_path, entry_name=entry_name, claim_path=claim_path, meta_path=meta_path,
                meta=meta, cleanup_sidecars=cleanup_sidecars)

    def _process_claim(
        self,
        *,
        entry_path: Path,
        entry_name: str,
        claim_path: Path,
        meta_path: Path,
        meta: dict[str, Any],
        cleanup_sidecars: tuple[Path, ...],
    ) -> DepositReceipt | None:
        """Hash the claimed file, enqueue it, record it and move it to `done/`."""
        tlp_value, claimed_iso = meta["tlp"], meta["claimed_at"]
        try:
            claim_st = os.lstat(claim_path)
        except FileNotFoundError:       # another worker recovered the claim
            return None
        regular = stat.S_ISREG(claim_st.st_mode)
        if not regular or claim_st.st_size > self.config.max_file_bytes:     # changed since it was listed
            refused = self._quarantine_entry(
                entry_path=claim_path,
                filename=entry_name,
                status="rejected",
                reason_code="file_too_large" if regular else "non_regular_file",
                detail=(f"File size {claim_st.st_size} exceeds max_file_bytes {self.config.max_file_bytes}"
                        if regular else "Claimed entry is no longer a regular file"),
                tlp=tlp_value,
                cleanup_paths=cleanup_sidecars,
            )
            if refused is not None and refused.status == "rejected":
                _remove_file_if_present(meta_path)
            return refused

        try:
            digest = _sha256_file(claim_path)
        except FileNotFoundError:
            return None
        except OSError as err:
            if err.errno == errno.ELOOP:        # swapped for a link or a pipe since the lstat
                return self._quarantine_entry(
                    entry_path=claim_path,
                    filename=entry_name,
                    status="rejected",
                    reason_code="non_regular_file",
                    detail="Claimed entry is no longer a regular file",
                    tlp=tlp_value,
                    cleanup_paths=cleanup_sidecars,
                )
            if not isinstance(err, PermissionError):
                raise
            refused = self._quarantine_entry(
                entry_path=claim_path,
                filename=entry_name,
                status="rejected",
                reason_code="unreadable_file",
                detail="The service has no permission to read this file",
                size_bytes=claim_st.st_size,
                tlp=tlp_value,
                cleanup_paths=cleanup_sidecars,
            )
            if refused is not None and refused.status == "rejected":
                _remove_file_if_present(meta_path)
            return refused
        size_bytes = claim_st.st_size
        meta["sha256"], meta["size_bytes"] = digest, size_bytes

        try:
            _atomic_write_json(meta_path, meta)
        except OSError as err:
            if err.errno == errno.ENOSPC:
                try:
                    self._restore_claim_to_incoming(claim_path, entry_name, meta)
                    _remove_file_if_present(meta_path)
                except OSError as restore_err:
                    _ = restore_err
                return self._make_receipt(
                    filename=entry_name,
                    status="deferred_disk_full",
                    reason_code="enospc",
                    source_path=entry_path,
                    sha256=digest,
                    size_bytes=size_bytes,
                    tlp=tlp_value,
                )
            raise

        with _file_lock(self.layout.ledger_lock_path):
            ledger = self._load_ledger_map()
            prior_job_id = ledger.get(digest)
            if prior_job_id is not None:
                duplicate_receipt = self._quarantine_entry(
                    entry_path=claim_path,
                    filename=entry_name,
                    status="duplicate",
                    reason_code="duplicate_content",
                    detail=f"Content SHA-256 already enqueued as job {prior_job_id}",
                    sha256=digest,
                    size_bytes=size_bytes,
                    tlp=tlp_value,
                    job_id=prior_job_id,
                    prior_job_id=prior_job_id,
                    cleanup_paths=cleanup_sidecars,
                )
                if duplicate_receipt is not None and duplicate_receipt.status == "duplicate":
                    _remove_file_if_present(meta_path)
                return duplicate_receipt

            metadata = {
                "schema_version": INBOX_SCHEMA_VERSION,
                "original_name": entry_name,
                "sha256": digest,
                "size_bytes": size_bytes,
                "actor_identity": self.config.actor_identity,
                "tlp": tlp_value,
                "worker_id": self.config.worker_id,
                "claimed_at": claimed_iso,
                "source_path": str(entry_path),
            }
            try:
                job_id = self.enqueue_fn(claim_path, metadata)
            except (DepositRefused, AlreadyImported) as verdict:
                known = verdict.job_id if isinstance(verdict, AlreadyImported) else None
                refused = self._quarantine_entry(
                    entry_path=claim_path,
                    filename=entry_name,
                    status="duplicate" if isinstance(verdict, AlreadyImported) else "rejected",
                    reason_code="already_imported" if isinstance(verdict, AlreadyImported) else verdict.reason_code,
                    detail=(f"The application already holds this content as job {known}"
                            if isinstance(verdict, AlreadyImported) else verdict.detail),
                    sha256=digest,
                    size_bytes=size_bytes,
                    tlp=tlp_value,
                    job_id=known,
                    prior_job_id=known,
                    cleanup_paths=cleanup_sidecars,
                )
                if refused is not None and refused.status != "deferred_disk_full":
                    _remove_file_if_present(meta_path)
                return refused
            except EnqueueUnavailable as unavailable:
                logger.warning("[inbox] %s stays in incoming/ for now: %s", claim_path.name, unavailable)
                self._restore_claim_to_incoming(claim_path, entry_name, meta)
                _remove_file_if_present(meta_path)
                return self._make_receipt(
                    filename=entry_name,
                    status="deferred",
                    reason_code="service_unavailable",
                    source_path=entry_path,
                    sha256=digest,
                    size_bytes=size_bytes,
                    tlp=tlp_value,
                )
            except OSError as err:
                if err.errno == errno.ENOSPC:
                    try:
                        self._restore_claim_to_incoming(claim_path, entry_name, meta)
                        _remove_file_if_present(meta_path)
                    except OSError as restore_err:
                        _ = restore_err
                    return self._make_receipt(
                        filename=entry_name,
                        status="deferred_disk_full",
                        reason_code="enospc",
                        source_path=entry_path,
                        sha256=digest,
                        size_bytes=size_bytes,
                        tlp=tlp_value,
                    )
                raise

            if not isinstance(job_id, str) or not job_id.strip():
                raise ValueError("enqueue_fn must return a non-empty string job_id")
            job_id = job_id.strip()

            enqueued_epoch, enqueued_iso = self._now()
            meta["enqueued_job_id"] = job_id
            meta["enqueued_at"] = enqueued_iso
            meta["enqueued_at_epoch"] = enqueued_epoch
            ledger_entry = {
                "schema_version": INBOX_SCHEMA_VERSION,
                "sha256": digest,
                "job_id": job_id,
                "original_name": entry_name,
                "size_bytes": size_bytes,
                "actor_identity": self.config.actor_identity,
                "tlp": tlp_value,
                "worker_id": self.config.worker_id,
                "enqueued_at": enqueued_iso,
            }
            # The job exists: either record is enough for the next run not to enqueue it again.
            disk_full = False
            for write_record in (
                lambda: self._append_ledger(ledger_entry),
                lambda: _atomic_write_json(meta_path, meta),
            ):
                try:
                    write_record()
                except OSError as err:
                    if err.errno != errno.ENOSPC:
                        raise
                    disk_full = True
            if disk_full:
                return self._make_receipt(
                    filename=entry_name,
                    status="deferred_disk_full",
                    reason_code="enospc",
                    source_path=entry_path,
                    sha256=digest,
                    size_bytes=size_bytes,
                    tlp=tlp_value,
                    job_id=job_id,
                )

        # Recorded, so the file never goes back to incoming/: its sidecars leave now, not
        # after the move, where a crash would hand them to the next file of that name.
        for sidecar in cleanup_sidecars:
            _remove_file_if_present(sidecar)

        done_path: Path | None = None
        try:
            done_path = self._move_into(claim_path, self.layout.done, entry_name)
        except FileNotFoundError:
            if os.path.lexists(claim_path):         # it is done/ that is gone
                raise
            # Another worker recovered the claim: the file is in done/, the job is ours.
            logger.warning("[inbox] %s was moved by another worker after it was enqueued", claim_path.name)
        except OSError as err:
            if err.errno == errno.ENOSPC:
                return self._make_receipt(
                    filename=entry_name,
                    status="deferred_disk_full",
                    reason_code="enospc",
                    source_path=entry_path,
                    sha256=digest,
                    size_bytes=size_bytes,
                    tlp=tlp_value,
                    job_id=job_id,
                )
            raise

        _remove_file_if_present(meta_path)

        return self._make_receipt(
            filename=entry_name,
            status="enqueued",
            reason_code="enqueued",
            source_path=entry_path,
            destination_path=done_path,
            sha256=digest,
            size_bytes=size_bytes,
            tlp=tlp_value,
            job_id=job_id,
        )

    def process_once(self, dry_run: bool = False) -> list[DepositReceipt]:
        """Scan ``incoming/`` deterministically and process eligible entries once."""
        self.layout.ensure_dirs()
        self.layout.check_same_filesystem()
        receipts: list[DepositReceipt] = []
        for entry_path in self._iter_incoming_entries(self.layout.incoming):
            receipt = self._process_entry(entry_path, dry_run=dry_run)
            if receipt is not None:
                receipts.append(receipt)
        return receipts

    def _quarantine_unreadable_claim(self, meta_path: Path) -> DepositReceipt | None:
        """Quarantine the claim of a ``.meta.json`` that cannot be read."""
        logger.warning("[inbox] %s is unreadable: its claim is quarantined", meta_path.name)
        claim_path = meta_path.with_name(meta_path.name[: -len(_META_SUFFIX)])
        try:
            if not stat.S_ISREG(os.lstat(claim_path).st_mode):
                return None
            digest = _sha256_file(claim_path)
        except FileNotFoundError:
            _remove_file_if_present(meta_path)
            return None
        with _file_lock(self.layout.ledger_lock_path):
            job_id = self._load_ledger_map().get(digest)
        receipt = self._quarantine_entry(
            entry_path=claim_path,
            filename=claim_path.name,
            status="rejected",
            reason_code="unreadable_claim_metadata",
            detail="The claim's .meta.json is unreadable: the original name and marking are unknown. "
                   "Deposit the file again with its marking"
                   + (f". Its content was already enqueued as job {job_id}" if job_id else ""),
            sha256=digest,
            job_id=job_id,
            prior_job_id=job_id,
        )
        if receipt is not None and receipt.status == "rejected":
            _remove_file_if_present(meta_path)
        return receipt

    def recover_stale_claims(self, now_epoch: float | None = None) -> list[DepositReceipt]:
        """Recover claims in ``processing/`` older than ``claim_stale_seconds``.

        Claims with a recorded ``enqueued_job_id`` (in ``.meta.json`` or in the
        deduplication ledger) are moved to ``done/`` without re-enqueuing.
        Unenqueued claims are atomically returned to ``incoming/`` for retry.
        A claim whose ``.meta.json`` cannot be read is quarantined: its name and its
        marking are lost with it, and the default marking could be a weaker one (#1662).
        """
        self.layout.ensure_dirs()
        self.layout.check_same_filesystem()
        current_epoch = float(self.clock_fn()) if now_epoch is None else float(now_epoch)
        receipts: list[DepositReceipt] = []

        meta_files = sorted(
            path
            for path in self.layout.processing.iterdir()
            if path.name.endswith(_META_SUFFIX)
        )
        for meta_path in meta_files:
            try:
                st = os.lstat(meta_path)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue

            meta: dict[str, Any] | None
            try:
                meta = _read_json_file(meta_path)
            except FileNotFoundError:
                continue
            except ValueError:
                meta = None
            try:
                claimed_epoch = float((meta or {})["claimed_at_epoch"])
            except (KeyError, TypeError, ValueError):
                claimed_epoch = math.nan
            if not math.isfinite(claimed_epoch):
                claimed_epoch = st.st_mtime
            if (current_epoch - claimed_epoch) < self.config.claim_stale_seconds:
                continue
            if meta is None:
                receipt = self._quarantine_unreadable_claim(meta_path)
                if receipt is not None:
                    receipts.append(receipt)
                continue

            claim_filename = str(meta.get("claim_filename") or meta_path.name[: -len(_META_SUFFIX)])
            original_name = str(meta.get("original_name") or claim_filename)
            if _is_unsafe_filename(claim_filename) or _is_unsafe_filename(original_name):
                continue

            claim_path = self.layout.processing / claim_filename
            if not os.path.lexists(claim_path):
                # The crash came before the file was taken, or after it left: the journal is all there is.
                if meta.get("enqueued_job_id"):
                    self._remove_old_sidecars(meta, claimed_epoch)
                _remove_file_if_present(meta_path)
                continue

            with _claim_lock(claim_path) as ours:
                if not ours:            # a worker is still on it, or has just finished
                    continue
                receipt = self._recover_claim(claim_path, meta_path, original_name, meta, claimed_epoch)
            if receipt is not None:
                receipts.append(receipt)

        return receipts

    def _recover_claim(self, claim_path: Path, meta_path: Path, original_name: str, meta: dict[str, Any],
                       claimed_epoch: float) -> DepositReceipt | None:
        """Finish an enqueued claim, or give the other back to `incoming/`."""
        digest = meta["sha256"] if isinstance(meta.get("sha256"), str) else None
        job_id = meta.get("enqueued_job_id")
        if not job_id and digest is not None:
            with _file_lock(self.layout.ledger_lock_path):
                job_id = self._load_ledger_map().get(digest)
        enqueued = isinstance(job_id, str) and bool(job_id)

        def receipt(status: str, reason_code: str, destination: Path | None = None) -> DepositReceipt:
            size_bytes = meta.get("size_bytes")
            return self._make_receipt(
                filename=original_name,
                status=status,
                reason_code=reason_code,
                source_path=claim_path,
                destination_path=destination,
                sha256=digest,
                size_bytes=size_bytes if isinstance(size_bytes, int) else None,
                tlp=str(meta.get("tlp") or self.config.default_tlp),
                job_id=job_id if enqueued else None,
            )

        try:
            if enqueued:
                moved = self._move_into(claim_path, self.layout.done, original_name)
            else:
                moved = self._restore_claim_to_incoming(claim_path, original_name, meta)
        except FileNotFoundError:       # another worker recovered it
            return None
        except OSError as err:
            if err.errno == errno.ENOSPC:
                return receipt("deferred_disk_full", "enospc")
            raise
        if enqueued:
            self._remove_old_sidecars(meta, claimed_epoch)
        _remove_file_if_present(meta_path)
        return receipt("recovered", "completed_after_enqueue_crash" if enqueued else "returned_to_incoming", moved)
