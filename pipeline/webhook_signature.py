"""The signature of a webhook (#684): made by api/webhooks.py, checked by the receiver.

The receiver needs nothing else of CTIParsor: `scripts/verify_webhook_signature.py` does the
check from a command line, and docs/webhooks.md writes it for another language.
"""
from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

SIGNATURE_HEADER = "X-CTIParsor-Signature"
TIMESTAMP_HEADER = "X-CTIParsor-Timestamp"
EVENT_ID_HEADER = "X-CTIParsor-Event-Id"
KEY_ID_HEADER = "X-CTIParsor-Key-Id"
DEFAULT_REPLAY_WINDOW_SECONDS = 300


def sign_webhook_payload(
    body_bytes: bytes,
    *,
    timestamp: int,
    event_id: str,
    signing_bytes: bytes,
) -> str:
    """Sign a webhook body with HMAC-SHA256 using `timestamp.event_id.body` input."""
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        raise ValueError("timestamp must be an integer epoch value")
    if not event_id or not event_id.strip():
        raise ValueError("event_id must be a non-empty string")
    if "." in event_id:                     # "." separates the parts of the signed text
        raise ValueError("event_id must not hold a '.'")
    if not isinstance(signing_bytes, (bytes, bytearray)) or not signing_bytes:
        raise ValueError("signing_bytes must be non-empty bytes")

    canonical = f"{timestamp}.{event_id}.".encode("utf-8") + body_bytes
    digest_hex = hmac.new(bytes(signing_bytes), canonical, hashlib.sha256).hexdigest()
    return f"v1={digest_hex}"


def verify_webhook_signature(
    body_bytes: bytes,
    *,
    signature: str,
    timestamp: int,
    event_id: str,
    key_id: str,
    keyring: Mapping[str, bytes],
    now_epoch: int,
    replay_window_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
) -> tuple[bool, str]:
    """Verify a webhook HMAC-SHA256 signature against a keyring and replay window."""
    if replay_window_seconds < 0:
        raise ValueError("replay_window_seconds must be non-negative")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        return (False, "invalid_timestamp")
    if not isinstance(now_epoch, int) or isinstance(now_epoch, bool):
        return (False, "invalid_now_epoch")

    candidate_bytes = keyring.get(key_id)
    if candidate_bytes is None or not isinstance(candidate_bytes, (bytes, bytearray)) or not candidate_bytes:
        return (False, "unknown_key_id")

    if abs(now_epoch - timestamp) > replay_window_seconds:
        return (False, "replay_window_exceeded")

    if not signature or not signature.startswith("v1="):
        return (False, "invalid_signature_format")
    if "." in event_id:
        return (False, "invalid_event_id")

    expected = sign_webhook_payload(
        body_bytes,
        timestamp=timestamp,
        event_id=event_id,
        signing_bytes=bytes(candidate_bytes),
    )
    if not hmac.compare_digest(signature, expected):
        return (False, "signature_mismatch")

    return (True, "valid")
