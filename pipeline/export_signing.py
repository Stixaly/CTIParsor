"""Cryptographic export signing and key lifecycle management (issue #692).

Provides opt-in, domain-separated Ed25519 signing and verification of raw
export bytes for an identified consumer, explicit operator-managed key
lifecycle (provisioning, encrypted backup, rotation, revocation), and secret
hygiene guards to prevent private key material from entering public artifacts.

A valid signature proves byte-for-byte integrity and origin under trust in the
signing key; it does not guarantee extraction quality.  No function in this
module generates signing keys implicitly.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SIGNATURE_SCHEMA_VERSION = "ctiparsor-export-signature/1"
TRUST_STORE_SCHEMA_VERSION = "ctiparsor-trust-store/1"
SUPPORTED_ALGORITHMS = ("Ed25519",)
STATUS_VERIFIED = "verified"
STATUS_UNVERIFIED = "unverified"
STATUS_REFUSED = "refused"

KEY_STATUS_ACTIVE = "active"
KEY_STATUS_RETIRED = "retired"
KEY_STATUS_REVOKED = "revoked"
KEY_STATUSES = (KEY_STATUS_ACTIVE, KEY_STATUS_RETIRED, KEY_STATUS_REVOKED)
VERIFICATION_STATUSES = (STATUS_VERIFIED, STATUS_UNVERIFIED, STATUS_REFUSED)

ENVELOPE_NOTE = (
    "Proves integrity and origin under trust in the signing key; "
    "does not guarantee extraction quality."
)

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PRIVATE_KEY_MARKER = "PRIVATE KEY"
_ED25519_SIGNATURE_LEN = 64


class ExportSigningError(Exception):
    """Base exception for export signing and trust store failures."""


class SigningNotConfiguredError(ExportSigningError):
    """Raised when signing is requested without explicit key configuration."""


class KeyLifecycleError(ExportSigningError):
    """Raised on invalid key provisioning, loading, rotation, or revocation."""


def _utc_now_iso() -> str:
    """Return the current UTC time formatted as ISO-8601 with trailing Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_timestamp(value: str, *, field_name: str = "timestamp") -> datetime:
    """Parse a timezone-aware ISO-8601 timestamp into UTC."""
    if not isinstance(value, str) or not value.strip():
        raise KeyLifecycleError(f"{field_name} must be a non-empty ISO-8601 string.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise KeyLifecycleError(f"{field_name} is not a valid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise KeyLifecycleError(f"{field_name} must include a timezone offset or trailing 'Z'.")
    return parsed.astimezone(timezone.utc)


def _normalize_iso_timestamp(
    value: str | None,
    *,
    default_now: bool = False,
    field_name: str = "timestamp",
) -> str:
    """Validate and normalize an ISO-8601 timestamp to UTC with trailing Z."""
    if value is None:
        if default_now:
            return _utc_now_iso()
        raise KeyLifecycleError(f"{field_name} is required.")
    return _parse_iso_timestamp(value, field_name=field_name).isoformat().replace("+00:00", "Z")


def _validate_identifier(value: str, *, field_name: str) -> str:
    """Validate that key_id and consumer_id contain only safe identifier characters."""
    if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value):
        raise KeyLifecycleError(
            f"{field_name} must match {_SAFE_ID_RE.pattern!r} (got invalid identifier)."
        )
    return value


def _public_key_raw_bytes(public_key: Ed25519PublicKey) -> bytes:
    """Return raw 32-byte Ed25519 public key encoding."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _public_key_to_pem(public_key: Ed25519PublicKey) -> str:
    """Serialize an Ed25519 public key as PEM SubjectPublicKeyInfo text."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _load_public_key_from_pem(public_key_pem: str) -> Ed25519PublicKey:
    """Load and validate an Ed25519 public key from PEM text."""
    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise KeyLifecycleError("public_key_pem must be a non-empty PEM string.")
    if contains_private_key_material(public_key_pem):
        raise ExportSigningError("Private key material is forbidden in public key metadata.")
    try:
        loaded = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
    except (UnicodeEncodeError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyLifecycleError("Invalid public_key_pem encoding.") from exc
    if not isinstance(loaded, Ed25519PublicKey):
        raise KeyLifecycleError("Unsupported public key algorithm: only Ed25519 is supported.")
    return loaded


def _compute_fingerprint_sha256(public_key_pem: str) -> str:
    """Compute SHA-256 hex fingerprint over normalized PEM public key bytes."""
    normalized = public_key_pem.strip().encode("ascii") + b"\n"
    return hashlib.sha256(normalized).hexdigest()


def contains_private_key_material(payload: Any) -> bool:
    """Recursively check whether a value contains PEM private key headers."""
    if isinstance(payload, str):
        return _PRIVATE_KEY_MARKER in payload
    if isinstance(payload, (bytes, bytearray, memoryview)):
        decoded = bytes(payload).decode("utf-8", errors="ignore")
        return _PRIVATE_KEY_MARKER in decoded
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            if contains_private_key_material(key) or contains_private_key_material(value):
                return True
        return False
    if isinstance(payload, (list, tuple, set, frozenset)):
        return any(contains_private_key_material(item) for item in payload)
    if dataclasses.is_dataclass(payload) and not isinstance(payload, type):
        return any(
            contains_private_key_material(getattr(payload, field.name))
            for field in dataclasses.fields(payload)
        )
    return False


@dataclass(frozen=True)
class SigningKeyMetadata:
    """Public metadata for an Ed25519 signing key; never stores private material."""

    key_id: str
    algorithm: str
    consumer_id: str
    status: str
    created_at: str
    not_before: str
    not_after: str | None
    revoked_at: str | None
    revocation_reason: str | None
    public_key_pem: str
    fingerprint_sha256: str

    def __post_init__(self) -> None:
        """Validate identifiers, lifecycle status, timestamps, and public key purity."""
        _validate_identifier(self.key_id, field_name="key_id")
        _validate_identifier(self.consumer_id, field_name="consumer_id")
        if self.algorithm not in SUPPORTED_ALGORITHMS:
            raise KeyLifecycleError(f"Unsupported algorithm: {self.algorithm!r}.")
        if self.status not in KEY_STATUSES:
            raise KeyLifecycleError(f"Invalid key status: {self.status!r}.")
        if contains_private_key_material(self):
            raise ExportSigningError("Private key material is forbidden in SigningKeyMetadata.")
        _parse_iso_timestamp(self.created_at, field_name="created_at")
        nb = _parse_iso_timestamp(self.not_before, field_name="not_before")
        if self.not_after is not None:
            na = _parse_iso_timestamp(self.not_after, field_name="not_after")
            if na < nb:
                raise KeyLifecycleError("not_after must not precede not_before.")
        if self.revoked_at is not None:
            _parse_iso_timestamp(self.revoked_at, field_name="revoked_at")
        if self.status == KEY_STATUS_REVOKED and (self.revoked_at is None or not self.revocation_reason):
            raise KeyLifecycleError("Revoked keys must record revoked_at and revocation_reason.")
        _load_public_key_from_pem(self.public_key_pem)
        expected_fp = _compute_fingerprint_sha256(self.public_key_pem)
        if not hmac.compare_digest(self.fingerprint_sha256, expected_fp):
            raise KeyLifecycleError("fingerprint_sha256 does not match public_key_pem.")

    def load_public_key(self) -> Ed25519PublicKey:
        """Return the validated Ed25519 public key object for this metadata entry."""
        return _load_public_key_from_pem(self.public_key_pem)

    def to_dict(self) -> dict[str, Any]:
        """Serialize public key metadata to a JSON-compatible dictionary."""
        data = {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "consumer_id": self.consumer_id,
            "status": self.status,
            "created_at": self.created_at,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "public_key_pem": self.public_key_pem,
            "fingerprint_sha256": self.fingerprint_sha256,
        }
        if contains_private_key_material(data):
            raise ExportSigningError("Private key material is forbidden in public key metadata.")
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SigningKeyMetadata:
        """Deserialize and validate public key metadata from a mapping."""
        if not isinstance(data, Mapping):
            raise ExportSigningError("SigningKeyMetadata entry must be a JSON object.")
        if contains_private_key_material(data):
            raise ExportSigningError("Private key material is forbidden in public key metadata.")
        required = (
            "key_id",
            "algorithm",
            "consumer_id",
            "status",
            "created_at",
            "not_before",
            "public_key_pem",
            "fingerprint_sha256",
        )
        missing = [field for field in required if field not in data]
        if missing:
            raise KeyLifecycleError(f"SigningKeyMetadata is missing required fields: {missing}.")
        return cls(
            key_id=str(data["key_id"]),
            algorithm=str(data["algorithm"]),
            consumer_id=str(data["consumer_id"]),
            status=str(data["status"]),
            created_at=str(data["created_at"]),
            not_before=str(data["not_before"]),
            not_after=None if data.get("not_after") is None else str(data["not_after"]),
            revoked_at=None if data.get("revoked_at") is None else str(data["revoked_at"]),
            revocation_reason=(
                None if data.get("revocation_reason") is None else str(data["revocation_reason"])
            ),
            public_key_pem=str(data["public_key_pem"]),
            fingerprint_sha256=str(data["fingerprint_sha256"]),
        )


@dataclass(frozen=True)
class SignedExportEnvelope:
    """Detached signature envelope binding metadata to exact raw export bytes."""

    schema_version: str
    algorithm: str
    key_id: str
    consumer_id: str
    signed_at: str
    payload_sha256: str
    payload_bytes_len: int
    canonical_domain: str
    signature_b64: str
    note: str = ENVELOPE_NOTE

    def __post_init__(self) -> None:
        """Reject any private key material embedded inside an envelope."""
        if contains_private_key_material(self):
            raise ExportSigningError("Private key material is forbidden in SignedExportEnvelope.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the signature envelope to a JSON-compatible dictionary."""
        data = {
            "schema_version": self.schema_version,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "consumer_id": self.consumer_id,
            "signed_at": self.signed_at,
            "payload_sha256": self.payload_sha256,
            "payload_bytes_len": self.payload_bytes_len,
            "canonical_domain": self.canonical_domain,
            "signature_b64": self.signature_b64,
            "note": self.note,
        }
        if contains_private_key_material(data):
            raise ExportSigningError("Private key material is forbidden in SignedExportEnvelope.")
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignedExportEnvelope:
        """Deserialize a detached signature envelope from a JSON object mapping."""
        if not isinstance(data, Mapping):
            raise ExportSigningError("SignedExportEnvelope must be a JSON object.")
        if contains_private_key_material(data):
            raise ExportSigningError("Private key material is forbidden in SignedExportEnvelope.")
        required = (
            "schema_version",
            "algorithm",
            "key_id",
            "consumer_id",
            "signed_at",
            "payload_sha256",
            "payload_bytes_len",
            "canonical_domain",
            "signature_b64",
        )
        missing = [field for field in required if field not in data]
        if missing:
            raise ExportSigningError(f"SignedExportEnvelope is missing required fields: {missing}.")
        payload_len = data["payload_bytes_len"]
        if not isinstance(payload_len, int) or isinstance(payload_len, bool) or payload_len < 0:
            raise ExportSigningError("payload_bytes_len must be a non-negative integer.")
        return cls(
            schema_version=str(data["schema_version"]),
            algorithm=str(data["algorithm"]),
            key_id=str(data["key_id"]),
            consumer_id=str(data["consumer_id"]),
            signed_at=str(data["signed_at"]),
            payload_sha256=str(data["payload_sha256"]),
            payload_bytes_len=payload_len,
            canonical_domain=str(data["canonical_domain"]),
            signature_b64=str(data["signature_b64"]),
            note=str(data.get("note", ENVELOPE_NOTE)),
        )


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of signing or verifying an export bundle."""

    status: str
    valid: bool
    key_id: str | None
    consumer_id: str | None
    reason_code: str
    message: str
    payload_sha256: str
    signed_at: str | None

    def __post_init__(self) -> None:
        """Ensure status is recognized, valid aligns strictly with verified, and no secrets exist."""
        if self.status not in VERIFICATION_STATUSES:
            raise ExportSigningError(f"Invalid verification status: {self.status!r}.")
        expected_valid = self.status == STATUS_VERIFIED
        if self.valid is not expected_valid:
            raise ExportSigningError(
                f"VerificationResult.valid must be {expected_valid} when status is {self.status!r}."
            )
        if contains_private_key_material(self):
            raise ExportSigningError("Private key material is forbidden in VerificationResult.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verification outcome to a JSON-compatible dictionary."""
        return {
            "status": self.status,
            "valid": self.valid,
            "key_id": self.key_id,
            "consumer_id": self.consumer_id,
            "reason_code": self.reason_code,
            "message": self.message,
            "payload_sha256": self.payload_sha256,
            "signed_at": self.signed_at,
        }


def build_signing_input(
    payload_bytes: bytes,
    *,
    key_id: str,
    consumer_id: str,
    signed_at: str,
    payload_sha256: str | None = None,
) -> bytes:
    """Build domain-separated signed bytes binding envelope metadata to raw export bytes."""
    if not isinstance(payload_bytes, bytes):
        raise ExportSigningError("payload_bytes must be raw bytes.")
    digest = hashlib.sha256(payload_bytes).hexdigest() if payload_sha256 is None else payload_sha256
    header = (
        f"{SIGNATURE_SCHEMA_VERSION}\n"
        f"key_id={key_id}\n"
        f"consumer_id={consumer_id}\n"
        f"signed_at={signed_at}\n"
        f"payload_sha256={digest}\n"
        f"payload_bytes_len={len(payload_bytes)}\n"
    ).encode("utf-8")
    return header + payload_bytes


def generate_signing_keypair(
    key_id: str,
    consumer_id: str,
    *,
    created_at: str | None = None,
    not_before: str | None = None,
    not_after: str | None = None,
    passphrase: bytes | None = None,
) -> tuple[bytes, SigningKeyMetadata]:
    """Generate an Ed25519 keypair explicitly for operator provisioning.

    Returns ``(private_key_pem_bytes, public_metadata)``. When ``passphrase`` is
    provided, the private key PEM is encrypted using
    ``BestAvailableEncryption(passphrase)``.
    """
    _validate_identifier(key_id, field_name="key_id")
    _validate_identifier(consumer_id, field_name="consumer_id")
    created_ts = _normalize_iso_timestamp(created_at, default_now=True, field_name="created_at")
    not_before_ts = (
        _normalize_iso_timestamp(not_before, field_name="not_before")
        if not_before is not None
        else created_ts
    )
    not_after_ts = (
        _normalize_iso_timestamp(not_after, field_name="not_after")
        if not_after is not None
        else None
    )
    if passphrase is None:
        encryption: serialization.KeySerializationEncryption = serialization.NoEncryption()
    else:
        if not isinstance(passphrase, bytes) or not passphrase:
            raise KeyLifecycleError("Passphrase must be non-empty bytes when provided.")
        encryption = serialization.BestAvailableEncryption(passphrase)

    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_pem = _public_key_to_pem(private_key.public_key())
    metadata = SigningKeyMetadata(
        key_id=key_id,
        algorithm="Ed25519",
        consumer_id=consumer_id,
        status=KEY_STATUS_ACTIVE,
        created_at=created_ts,
        not_before=not_before_ts,
        not_after=not_after_ts,
        revoked_at=None,
        revocation_reason=None,
        public_key_pem=public_pem,
        fingerprint_sha256=_compute_fingerprint_sha256(public_pem),
    )
    return private_pem, metadata


def load_private_key_from_pem(
    private_pem: bytes,
    *,
    passphrase: bytes | None = None,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM without leaking key material on error."""
    if not isinstance(private_pem, bytes) or not private_pem.strip():
        raise KeyLifecycleError("Private key PEM must be non-empty bytes.")
    if passphrase is not None and not isinstance(passphrase, bytes):
        raise KeyLifecycleError("Passphrase must be bytes when provided.")
    try:
        loaded = serialization.load_pem_private_key(private_pem, password=passphrase)
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise KeyLifecycleError(
            "Failed to load signing key PEM: corrupt key data or incorrect passphrase."
        ) from exc
    if not isinstance(loaded, Ed25519PrivateKey):
        raise KeyLifecycleError("Unsupported private key algorithm: only Ed25519 is supported.")
    return loaded


class TrustStore:
    """Public-key trust store tracking active, retired, and revoked signing keys."""

    def __init__(
        self,
        keys: Mapping[str, SigningKeyMetadata] | None = None,
        *,
        schema_version: str = TRUST_STORE_SCHEMA_VERSION,
    ) -> None:
        """Initialize a trust store containing only public SigningKeyMetadata entries."""
        if schema_version != TRUST_STORE_SCHEMA_VERSION:
            raise ExportSigningError(f"Unsupported trust store schema version: {schema_version!r}.")
        self.schema_version = schema_version
        self._keys: dict[str, SigningKeyMetadata] = {}
        if keys is not None:
            for key_id, metadata in keys.items():
                if metadata.key_id != key_id:
                    raise KeyLifecycleError(
                        f"TrustStore mapping key {key_id!r} does not match metadata key_id {metadata.key_id!r}."
                    )
                self.add_key(metadata)

    @property
    def keys(self) -> dict[str, SigningKeyMetadata]:
        """Return a shallow copy of the public key metadata mapping."""
        return dict(self._keys)

    def add_key(self, metadata: SigningKeyMetadata, *, replace: bool = False) -> None:
        """Add a validated public key entry, refusing duplicates unless replace is True."""
        if not isinstance(metadata, SigningKeyMetadata):
            raise ExportSigningError("TrustStore accepts only SigningKeyMetadata instances.")
        if contains_private_key_material(metadata):
            raise ExportSigningError("Private key material is forbidden in TrustStore.")
        if metadata.key_id in self._keys and not replace:
            raise KeyLifecycleError(f"Key {metadata.key_id!r} already exists in trust store.")
        self._keys[metadata.key_id] = metadata

    def get_key(self, key_id: str) -> SigningKeyMetadata | None:
        """Look up public key metadata by key_id, returning None if absent."""
        return self._keys.get(key_id)

    def rotate_key(
        self,
        old_key_id: str,
        new_metadata: SigningKeyMetadata,
        *,
        retired_at: str | None = None,
    ) -> SigningKeyMetadata:
        """Retire an active key and register a new active replacement for the same consumer."""
        old_meta = self._keys.get(old_key_id)
        if old_meta is None:
            raise KeyLifecycleError(f"Cannot rotate unknown key_id {old_key_id!r}.")
        if old_meta.status != KEY_STATUS_ACTIVE:
            raise KeyLifecycleError(
                f"Cannot rotate key {old_key_id!r} because its status is {old_meta.status!r}."
            )
        if new_metadata.key_id == old_key_id or new_metadata.key_id in self._keys:
            raise KeyLifecycleError(f"Replacement key_id {new_metadata.key_id!r} already exists.")
        if new_metadata.consumer_id != old_meta.consumer_id:
            raise KeyLifecycleError(
                "Replacement key consumer_id must match the rotated key's consumer_id."
            )
        if new_metadata.status != KEY_STATUS_ACTIVE:
            raise KeyLifecycleError("Replacement key must have status 'active'.")

        retired_ts = _normalize_iso_timestamp(retired_at, default_now=True, field_name="retired_at")
        retired_dt = _parse_iso_timestamp(retired_ts, field_name="retired_at")
        old_nb_dt = _parse_iso_timestamp(old_meta.not_before, field_name="not_before")
        if retired_dt < old_nb_dt:
            raise KeyLifecycleError("retired_at must not precede the rotated key's not_before timestamp.")

        effective_not_after = old_meta.not_after
        if effective_not_after is None or retired_dt < _parse_iso_timestamp(
            effective_not_after, field_name="not_after"
        ):
            effective_not_after = retired_ts

        retired_meta = dataclasses.replace(
            old_meta,
            status=KEY_STATUS_RETIRED,
            not_after=effective_not_after,
        )
        self._keys[old_key_id] = retired_meta
        self._keys[new_metadata.key_id] = new_metadata
        return retired_meta

    def revoke_key(
        self,
        key_id: str,
        *,
        revoked_at: str | None = None,
        reason: str,
    ) -> SigningKeyMetadata:
        """Mark a key as revoked with a timestamp and non-empty reason."""
        existing = self._keys.get(key_id)
        if existing is None:
            raise KeyLifecycleError(f"Cannot revoke unknown key_id {key_id!r}.")
        if not isinstance(reason, str) or not reason.strip():
            raise KeyLifecycleError("Revocation reason must be a non-empty string.")
        if contains_private_key_material(reason):
            raise ExportSigningError("Private key material is forbidden in revocation reason.")
        revoked_ts = _normalize_iso_timestamp(revoked_at, default_now=True, field_name="revoked_at")
        revoked_meta = dataclasses.replace(
            existing,
            status=KEY_STATUS_REVOKED,
            revoked_at=revoked_ts,
            revocation_reason=reason.strip(),
        )
        self._keys[key_id] = revoked_meta
        return revoked_meta

    def to_dict(self) -> dict[str, Any]:
        """Serialize the trust store to a JSON-compatible dictionary without secrets."""
        payload = {
            "schema_version": self.schema_version,
            "keys": [self._keys[key_id].to_dict() for key_id in sorted(self._keys)],
        }
        if contains_private_key_material(payload):
            raise ExportSigningError("Private key material is forbidden in TrustStore output.")
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustStore:
        """Deserialize and validate a trust store from a JSON object mapping."""
        if not isinstance(data, Mapping):
            raise ExportSigningError("Trust store JSON root must be an object.")
        if contains_private_key_material(data):
            raise ExportSigningError("Private key material is forbidden in TrustStore input.")
        schema_version = str(data.get("schema_version", ""))
        if schema_version != TRUST_STORE_SCHEMA_VERSION:
            raise ExportSigningError(f"Unsupported trust store schema version: {schema_version!r}.")
        raw_keys = data.get("keys")
        if not isinstance(raw_keys, list):
            raise ExportSigningError("Trust store 'keys' field must be a list.")
        store = cls(schema_version=schema_version)
        for entry in raw_keys:
            store.add_key(SigningKeyMetadata.from_dict(entry))
        return store

    def save_json(self, path: str | Path) -> None:
        """Write the public trust store as canonical UTF-8 JSON."""
        encoded = json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"
        if contains_private_key_material(encoded):
            raise ExportSigningError("Private key material is forbidden in trust store files.")
        Path(path).write_text(encoded, encoding="utf-8")

    @classmethod
    def load_json(cls, path: str | Path) -> TrustStore:
        """Load and validate a public trust store JSON file."""
        raw_text = Path(path).read_text(encoding="utf-8")
        if contains_private_key_material(raw_text):
            raise ExportSigningError("Private key material is forbidden in trust store files.")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ExportSigningError(f"Invalid trust store JSON: {exc}") from exc
        return cls.from_dict(parsed)


def sign_export_bytes(
    payload_bytes: bytes,
    *,
    private_key: Ed25519PrivateKey | None,
    key_id: str | None,
    consumer_id: str | None,
    signed_at: str | None = None,
    trust_store: TrustStore | None = None,
) -> SignedExportEnvelope:
    """Sign exact raw export bytes with an explicitly configured Ed25519 private key."""
    if private_key is None or not key_id or not consumer_id:
        raise SigningNotConfiguredError(
            "Explicit private_key, key_id, and consumer_id are required to sign exports."
        )
    if not isinstance(payload_bytes, bytes):
        raise ExportSigningError("payload_bytes must be raw bytes.")
    if not isinstance(private_key, Ed25519PrivateKey):
        raise KeyLifecycleError("Unsupported private key algorithm: only Ed25519 is supported.")
    _validate_identifier(key_id, field_name="key_id")
    _validate_identifier(consumer_id, field_name="consumer_id")

    signed_ts = _normalize_iso_timestamp(signed_at, default_now=True, field_name="signed_at")
    signed_dt = _parse_iso_timestamp(signed_ts, field_name="signed_at")

    if trust_store is not None:
        metadata = trust_store.get_key(key_id)
        if metadata is None:
            raise KeyLifecycleError(f"Signing key {key_id!r} is not registered in the trust store.")
        if metadata.consumer_id != consumer_id:
            raise KeyLifecycleError(
                f"Signing key {key_id!r} is bound to a different consumer_id."
            )
        actual_pub = _public_key_raw_bytes(private_key.public_key())
        expected_pub = _public_key_raw_bytes(metadata.load_public_key())
        if not hmac.compare_digest(actual_pub, expected_pub):
            raise KeyLifecycleError(
                f"Private key does not match the public key registered for {key_id!r}."
            )
        if metadata.status != KEY_STATUS_ACTIVE:
            raise KeyLifecycleError(
                f"Signing key {key_id!r} cannot sign new exports (status is {metadata.status!r})."
            )
        not_before_dt = _parse_iso_timestamp(metadata.not_before, field_name="not_before")
        not_after_dt = (
            _parse_iso_timestamp(metadata.not_after, field_name="not_after")
            if metadata.not_after is not None
            else None
        )
        if signed_dt < not_before_dt or (not_after_dt is not None and signed_dt > not_after_dt):
            raise KeyLifecycleError(
                f"Signing timestamp {signed_ts!r} is outside validity window for key {key_id!r}."
            )

    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    signing_input = build_signing_input(
        payload_bytes,
        key_id=key_id,
        consumer_id=consumer_id,
        signed_at=signed_ts,
        payload_sha256=payload_sha256,
    )
    signature_b64 = base64.b64encode(private_key.sign(signing_input)).decode("ascii")
    return SignedExportEnvelope(
        schema_version=SIGNATURE_SCHEMA_VERSION,
        algorithm="Ed25519",
        key_id=key_id,
        consumer_id=consumer_id,
        signed_at=signed_ts,
        payload_sha256=payload_sha256,
        payload_bytes_len=len(payload_bytes),
        canonical_domain=SIGNATURE_SCHEMA_VERSION,
        signature_b64=signature_b64,
        note=ENVELOPE_NOTE,
    )


def sign_export_or_unverified(
    payload_bytes: bytes,
    *,
    private_key: Ed25519PrivateKey | None = None,
    key_id: str | None = None,
    consumer_id: str | None = None,
    require_signed: bool = False,
    signed_at: str | None = None,
    trust_store: TrustStore | None = None,
) -> tuple[SignedExportEnvelope | None, VerificationResult]:
    """Sign export bytes when configured, or return unverified/refused without creating keys."""
    if not isinstance(payload_bytes, bytes):
        raise ExportSigningError("payload_bytes must be raw bytes.")
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    if private_key is None or not key_id or not consumer_id:
        if require_signed:
            return None, VerificationResult(
                status=STATUS_REFUSED,
                valid=False,
                key_id=key_id,
                consumer_id=consumer_id,
                reason_code="signing_not_configured",
                message="Signing is required but no explicit signing key is configured.",
                payload_sha256=payload_sha256,
                signed_at=None,
            )
        return None, VerificationResult(
            status=STATUS_UNVERIFIED,
            valid=False,
            key_id=key_id,
            consumer_id=consumer_id,
            reason_code="signing_not_configured",
            message="Export signing is not configured; no key was generated implicitly.",
            payload_sha256=payload_sha256,
            signed_at=None,
        )

    envelope = sign_export_bytes(
        payload_bytes,
        private_key=private_key,
        key_id=key_id,
        consumer_id=consumer_id,
        signed_at=signed_at,
        trust_store=trust_store,
    )
    return envelope, VerificationResult(
        status=STATUS_VERIFIED,
        valid=True,
        key_id=envelope.key_id,
        consumer_id=envelope.consumer_id,
        reason_code="signature_valid",
        message="Export signed with explicitly configured Ed25519 key.",
        payload_sha256=envelope.payload_sha256,
        signed_at=envelope.signed_at,
    )


def verify_export_bytes(
    payload_bytes: bytes,
    envelope: SignedExportEnvelope,
    trust_store: TrustStore,
    *,
    expected_consumer_id: str | None = None,
    reference_time: str | None = None,
) -> VerificationResult:
    """Verify a detached Ed25519 signature envelope against exact raw export bytes."""
    if not isinstance(payload_bytes, bytes):
        raise ExportSigningError("payload_bytes must be raw bytes.")
    actual_sha256 = hashlib.sha256(payload_bytes).hexdigest()

    def _result(status: str, reason_code: str, message: str) -> VerificationResult:
        return VerificationResult(
            status=status,
            valid=(status == STATUS_VERIFIED),
            key_id=envelope.key_id,
            consumer_id=envelope.consumer_id,
            reason_code=reason_code,
            message=message,
            payload_sha256=actual_sha256,
            signed_at=envelope.signed_at,
        )

    if envelope.schema_version != SIGNATURE_SCHEMA_VERSION:
        return _result(
            STATUS_REFUSED,
            "unsupported_schema_version",
            f"Unsupported signature schema version: {envelope.schema_version!r}.",
        )
    if envelope.algorithm not in SUPPORTED_ALGORITHMS:
        return _result(
            STATUS_REFUSED,
            "unsupported_algorithm",
            f"Unsupported signature algorithm: {envelope.algorithm!r}.",
        )
    if envelope.canonical_domain != SIGNATURE_SCHEMA_VERSION:
        return _result(
            STATUS_REFUSED,
            "unsupported_canonical_domain",
            f"Unsupported canonical domain: {envelope.canonical_domain!r}.",
        )
    if expected_consumer_id is not None and envelope.consumer_id != expected_consumer_id:
        return _result(
            STATUS_REFUSED,
            "wrong_signer_consumer",
            f"Signature consumer_id {envelope.consumer_id!r} does not match expected {expected_consumer_id!r}.",
        )

    metadata = trust_store.get_key(envelope.key_id)
    if metadata is None:
        return _result(
            STATUS_UNVERIFIED,
            "unknown_key_id",
            f"Signing key {envelope.key_id!r} is not present in the trust store.",
        )

    if metadata.consumer_id != envelope.consumer_id:
        return _result(
            STATUS_REFUSED,
            "wrong_signer_consumer",
            f"Key {envelope.key_id!r} is bound to consumer {metadata.consumer_id!r}, "
            f"not {envelope.consumer_id!r}.",
        )

    if metadata.status == KEY_STATUS_REVOKED:
        reason = metadata.revocation_reason or "revoked"
        return _result(
            STATUS_REFUSED,
            "key_revoked",
            f"Signing key {envelope.key_id!r} was revoked: {reason}.",
        )

    try:
        signed_dt = _parse_iso_timestamp(envelope.signed_at, field_name="signed_at")
    except KeyLifecycleError as exc:
        return _result(STATUS_REFUSED, "invalid_signed_at", str(exc))

    if reference_time is not None:
        try:
            ref_dt = _parse_iso_timestamp(reference_time, field_name="reference_time")
        except KeyLifecycleError as exc:
            return _result(STATUS_REFUSED, "invalid_reference_time", str(exc))
        if signed_dt > ref_dt:
            return _result(
                STATUS_REFUSED,
                "signed_outside_validity_window",
                f"Signature timestamp {envelope.signed_at!r} is after reference time {reference_time!r}.",
            )

    not_before_dt = _parse_iso_timestamp(metadata.not_before, field_name="not_before")
    not_after_dt = (
        _parse_iso_timestamp(metadata.not_after, field_name="not_after")
        if metadata.not_after is not None
        else None
    )
    if signed_dt < not_before_dt or (not_after_dt is not None and signed_dt > not_after_dt):
        return _result(
            STATUS_REFUSED,
            "signed_outside_validity_window",
            f"Signature timestamp {envelope.signed_at!r} falls outside the validity window "
            f"of key {envelope.key_id!r}.",
        )

    if envelope.payload_bytes_len != len(payload_bytes) or not hmac.compare_digest(
        envelope.payload_sha256,
        actual_sha256,
    ):
        return _result(
            STATUS_REFUSED,
            "payload_tampered_or_transformed",
            "Export bytes do not match the signed SHA-256 digest and byte length.",
        )

    try:
        signature_bytes = base64.b64decode(envelope.signature_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return _result(STATUS_REFUSED, "invalid_signature", "Signature is not valid base64.")
    if len(signature_bytes) != _ED25519_SIGNATURE_LEN:
        return _result(
            STATUS_REFUSED,
            "invalid_signature",
            f"Ed25519 signature must be {_ED25519_SIGNATURE_LEN} bytes.",
        )

    signing_input = build_signing_input(
        payload_bytes,
        key_id=envelope.key_id,
        consumer_id=envelope.consumer_id,
        signed_at=envelope.signed_at,
        payload_sha256=envelope.payload_sha256,
    )
    try:
        metadata.load_public_key().verify(signature_bytes, signing_input)
    except InvalidSignature:
        return _result(
            STATUS_REFUSED,
            "invalid_signature",
            "Ed25519 signature verification failed over exact export bytes.",
        )

    return _result(
        STATUS_VERIFIED,
        "signature_valid",
        "Signature verified over exact export bytes.",
    )
