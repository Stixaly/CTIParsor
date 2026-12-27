#!/usr/bin/env python3
"""Verify a CTIParsor lifecycle webhook signature from the command line (#684)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.webhook_signature import (
    DEFAULT_REPLAY_WINDOW_SECONDS,
    verify_webhook_signature,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for signature verification."""
    parser = argparse.ArgumentParser(
        description="Verify an HMAC-SHA256 signature for a CTIParsor lifecycle webhook payload.",
    )
    parser.add_argument("--payload", required=True, help="Path to the raw webhook payload bytes file.")
    parser.add_argument("--signature", required=True, help="Signature header value (expected format: v1=<hex>).")
    parser.add_argument("--timestamp", required=True, type=int, help="Timestamp header value as Unix epoch seconds.")
    parser.add_argument("--event-id", required=True, help="Event identifier from the webhook header.")
    parser.add_argument("--key-id", required=True, help="Key identifier from the webhook header.")
    parser.add_argument(
        "--key-env",
        required=True,
        help="Name of the environment variable containing the HMAC signing material (UTF-8).",
    )
    parser.add_argument(
        "--replay-window",
        type=int,
        default=DEFAULT_REPLAY_WINDOW_SECONDS,
        help=f"Maximum allowed clock skew in seconds (default: {DEFAULT_REPLAY_WINDOW_SECONDS}).",
    )
    parser.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional reference Unix epoch timestamp (defaults to current time).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit verification output as a single JSON object.",
    )
    return parser


def _emit(result: dict[str, object], *, as_json: bool) -> None:
    """Print verification status without ever exposing signing material."""
    if as_json:
        print(json.dumps(result, sort_keys=True))
    elif result["valid"]:
        print(f"VALID: {result['reason']} (event_id={result['event_id']}, key_id={result['key_id']})")
    else:
        print(f"INVALID: {result['reason']} (event_id={result['event_id']}, key_id={result['key_id']})")


def main(argv: list[str] | None = None) -> int:
    """Run the webhook signature verification CLI and return exit code 0 or 1."""
    parser = build_parser()
    args = parser.parse_args(argv)

    result: dict[str, object] = {
        "valid": False,
        "reason": "verification_error",
        "event_id": args.event_id,
        "key_id": args.key_id,
    }

    if args.replay_window < 0:
        result["reason"] = "invalid_replay_window"
        _emit(result, as_json=args.json)
        return 1

    env_value = os.environ.get(args.key_env)
    if not env_value:
        result["reason"] = "missing_key_env"
        _emit(result, as_json=args.json)
        return 1

    payload_path = Path(args.payload)
    try:
        body_bytes = payload_path.read_bytes()
    except OSError:
        result["reason"] = "payload_read_error"
        _emit(result, as_json=args.json)
        return 1

    now_epoch = int(time.time()) if args.now is None else args.now
    keyring = {args.key_id: env_value.encode("utf-8")}
    try:
        valid, reason = verify_webhook_signature(
            body_bytes,
            signature=args.signature,
            timestamp=args.timestamp,
            event_id=args.event_id,
            key_id=args.key_id,
            keyring=keyring,
            now_epoch=now_epoch,
            replay_window_seconds=args.replay_window,
        )
    except ValueError:
        result["reason"] = "verification_error"
        _emit(result, as_json=args.json)
        return 1

    result["valid"] = valid
    result["reason"] = reason
    _emit(result, as_json=args.json)
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
