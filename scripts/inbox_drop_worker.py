#!/usr/bin/env python3
"""Local CLI worker for the atomic drop-folder inbox and quarantine (#693).

Processes ``<root>/incoming/`` once using :class:`pipeline.inbox_drop.InboxDropProcessor`
and records deterministic local job handoffs in ``<root>/state/enqueued.jsonl``
without starting a daemon or connecting to a live database or API.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.inbox_drop import (  # noqa: E402
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MIN_FREE_BYTES,
    INBOX_SCHEMA_VERSION,
    VALID_DEPOSIT_MODES,
    VALID_TLP_LEVELS,
    DepositReceipt,
    InboxConfig,
    InboxDropProcessor,
    InboxLayoutError,
    append_json_line,
    open_regular,
)

# A deposit that stays where it is until someone acts on the machine, not on the file (#1672).
_BLOCKED_REASONS = frozenset({"cross_filesystem"})


def exit_code(receipts: Iterable[DepositReceipt]) -> int:
    """1 when a deposit could not be dealt with because of the machine, 0 otherwise."""
    return int(any(r.status == "deferred_disk_full" or r.reason_code in _BLOCKED_REASONS for r in receipts))


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of ``path`` in 64 KiB chunks."""
    digest = hashlib.sha256()
    with open_regular(path) as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _make_local_enqueue_handler(root_dir: Path):
    """Build a local-only enqueue handler writing to ``state/enqueued.jsonl``."""
    manifest_path = root_dir / "state" / "enqueued.jsonl"

    def enqueue(claim_path: Path, metadata: dict[str, Any]) -> str:
        digest = metadata.get("sha256")
        if not isinstance(digest, str) or len(digest) < 12:
            digest = _sha256_file(claim_path)
        job_id = f"local-{digest[:12]}"
        record = {
            "schema_version": INBOX_SCHEMA_VERSION,
            "job_id": job_id,
            "sha256": digest,
            "original_name": metadata.get("original_name", claim_path.name),
            "size_bytes": metadata.get("size_bytes"),
            "actor_identity": metadata.get("actor_identity"),
            "tlp": metadata.get("tlp"),
            "worker_id": metadata.get("worker_id"),
            "claimed_at": metadata.get("claimed_at"),
            "claim_path": str(claim_path),
        }
        append_json_line(manifest_path, record)
        return job_id

    return enqueue


def _format_receipt(receipt: DepositReceipt) -> str:
    """Format a receipt as a concise single-line text summary."""
    job_part = f" job_id={receipt.job_id}" if receipt.job_id else ""
    dest_part = f" dest={receipt.destination_path}" if receipt.destination_path else ""
    return f"[{receipt.status}] {receipt.filename} ({receipt.reason_code}) tlp={receipt.tlp}{job_part}{dest_part}"


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the drop-folder worker."""
    parser = argparse.ArgumentParser(
        description="Process an atomic CTIParsor drop-folder inbox once (local manifest enqueue).",
        epilog="Exit code: 0 when every deposit was dealt with (a rejected or a partial one included), "
               "1 when at least one waits for disk space or is on another filesystem, "
               "2 when the configuration or the layout is refused.",
    )
    parser.add_argument("--root", type=Path, required=True, help="Root directory of the drop-folder inbox.")
    parser.add_argument("--worker-id", default="worker-1", help="Unique worker identifier (default: worker-1).")
    parser.add_argument(
        "--mode",
        choices=VALID_DEPOSIT_MODES,
        default="atomic_rename",
        help="Deposit protocol (default: atomic_rename).",
    )
    parser.add_argument(
        "--tlp",
        choices=sorted(VALID_TLP_LEVELS),
        default="TLP:AMBER",
        help="Default TLP marking applied when no .tlp sidecar is present (default: TLP:AMBER).",
    )
    parser.add_argument(
        "--actor",
        default="inbox-drop",
        help="Actor identity recorded on enqueued jobs and receipts (default: inbox-drop).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum accepted file size in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    parser.add_argument(
        "--min-free-bytes",
        type=int,
        default=DEFAULT_MIN_FREE_BYTES,
        help=f"Minimum required free disk bytes before claiming/moving (default: {DEFAULT_MIN_FREE_BYTES}).",
    )
    parser.add_argument(
        "--stale-seconds",
        type=float,
        default=300.0,
        help="Age threshold in seconds for stale claim recovery (default: 300.0).",
    )
    parser.add_argument(
        "--recover-stale",
        action="store_true",
        help="Recover stale claims in processing/ before scanning incoming/.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate incoming/ entries without moving files or calling enqueue.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output instead of plain text lines.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one pass of the drop-folder inbox worker and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = InboxConfig(
            root_dir=args.root,
            worker_id=args.worker_id,
            deposit_mode=args.mode,
            max_file_bytes=args.max_bytes,
            min_free_bytes=args.min_free_bytes,
            default_tlp=args.tlp,
            actor_identity=args.actor,
            claim_stale_seconds=args.stale_seconds,
        )
    except ValueError as err:
        print(f"Configuration error: {err}", file=sys.stderr)
        return 2

    processor = InboxDropProcessor(config, _make_local_enqueue_handler(config.root_dir))
    recovered: list[DepositReceipt] = []
    try:
        if args.recover_stale and not args.dry_run:
            recovered = processor.recover_stale_claims()
        receipts = processor.process_once(dry_run=args.dry_run)
    except InboxLayoutError as err:
        print(f"Configuration error: {err}", file=sys.stderr)
        return 2

    if args.json:
        payload = {
            "schema_version": INBOX_SCHEMA_VERSION,
            "dry_run": bool(args.dry_run),
            "worker_id": config.worker_id,
            "deposit_mode": config.deposit_mode,
            "recovered": [r.to_dict() for r in recovered],
            "receipts": [r.to_dict() for r in receipts],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for receipt in (*recovered, *receipts):
            print(_format_receipt(receipt))
    return exit_code((*recovered, *receipts))


if __name__ == "__main__":
    raise SystemExit(main())
