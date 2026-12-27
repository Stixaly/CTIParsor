"""The signature of an export by this installation (#692): off until a key is configured.

The key, its passphrase and the trust store are files the operator writes with
`scripts/verify_export_signature.py keygen`.  They are read at each export, so a key is rotated or
revoked without a restart.  Nothing here creates a key, and no message holds one.
"""
from __future__ import annotations

import os
import stat

from pipeline.export_signing import (
    SignedExportEnvelope,
    TrustStore,
    load_private_key_from_pem,
    sign_export_bytes,
)

_MAX_BYTES = 64 * 1024


class SigningError(Exception):
    """The configuration does not allow a signature; the message names the setting, never a secret."""


def enabled() -> bool:
    """Whether the operator configured a signing key."""
    return bool((os.getenv("EXPORT_SIGNING_KEY_FILE") or "").strip())


def _private_bytes(setting: str) -> bytes:
    """The content of the private file a setting names: a regular file, for its owner only."""
    path = (os.getenv(setting) or "").strip()
    if not path:
        raise SigningError(f"{setting} is not set")
    try:
        # O_NONBLOCK: a named pipe with no writer would block the open for ever.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, ValueError):
        raise SigningError(f"{setting} cannot be read") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SigningError(f"{setting} is not a regular file")
        if info.st_mode & 0o077:
            raise SigningError(f"{setting} is accessible to group or others (chmod 600)")
        content = os.read(fd, _MAX_BYTES + 1)
    except OSError:
        raise SigningError(f"{setting} cannot be read") from None
    finally:
        os.close(fd)
    if not content.strip() or len(content) > _MAX_BYTES:
        raise SigningError(f"{setting} is empty or too large")
    return content


def sign(payload: bytes) -> SignedExportEnvelope:
    """The detached signature of these exact bytes.

    The trust store decides: a key it does not hold, retired or revoked, or outside its dates, signs nothing.
    Raises SigningError."""
    pem = _private_bytes("EXPORT_SIGNING_KEY_FILE")
    passphrase = None
    if (os.getenv("EXPORT_SIGNING_PASSPHRASE_FILE") or "").strip():
        passphrase = _private_bytes("EXPORT_SIGNING_PASSPHRASE_FILE").rstrip(b"\r\n")
    key_id = (os.getenv("EXPORT_SIGNING_KEY_ID") or "").strip()
    if not key_id:
        raise SigningError("EXPORT_SIGNING_KEY_ID is not set")
    trust_path = (os.getenv("EXPORT_SIGNING_TRUST_STORE") or "").strip()
    if not trust_path:
        raise SigningError("EXPORT_SIGNING_TRUST_STORE is not set")
    try:
        trust_store = TrustStore.load_json(trust_path)
    except (OSError, ValueError, TypeError, KeyError):
        raise SigningError("EXPORT_SIGNING_TRUST_STORE cannot be read as a trust store") from None
    metadata = trust_store.get_key(key_id)
    if metadata is None:
        raise SigningError("EXPORT_SIGNING_KEY_ID is not in the trust store")
    try:
        private_key = load_private_key_from_pem(pem, passphrase=passphrase)
    except ValueError:
        raise SigningError("EXPORT_SIGNING_KEY_FILE does not hold a usable Ed25519 key, "
                           "or EXPORT_SIGNING_PASSPHRASE_FILE is wrong or missing") from None
    try:
        return sign_export_bytes(payload, private_key=private_key, key_id=key_id,
                                 consumer_id=metadata.consumer_id, trust_store=trust_store)
    except ValueError as exc:   # retired, revoked, outside its dates, or another key pair: no secret in it
        raise SigningError(str(exc)) from None
