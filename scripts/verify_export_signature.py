#!/usr/bin/env python3
"""Standalone CLI for provisioning, signing, verifying, rotating, and revoking export keys."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.export_signing import (
    STATUS_UNVERIFIED,
    STATUS_VERIFIED,
    SignedExportEnvelope,
    TrustStore,
    contains_private_key_material,
    generate_signing_keypair,
    load_private_key_from_pem,
    sign_export_bytes,
    verify_export_bytes,
)


def _read_passphrase_from_env(var_name: str | None) -> bytes | None:
    """Read an optional passphrase from an environment variable without printing it."""
    if var_name is None:
        return None
    raw = os.environ.get(var_name)
    if not raw:
        raise ValueError(f"Environment variable {var_name!r} is unset or empty.")
    return raw.encode("utf-8")


def _write_private_key_file(path: Path, private_pem: bytes) -> None:
    """Write a private key file with strict 0o600 permissions, and say so when the system
    does not apply them (Windows, or a mounted drive that keeps no mode) (#1692)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        if os.name == "posix":
            os.chmod(path, 0o600)       # a file that was already there keeps its mode: before the key is in it
        handle.write(private_pem)
    if not _is_private(path):
        print(f"warning: {path} may be readable by other users: this system did not apply the 0600 mode. "
              "Restrict it by hand (on Windows: icacls <file> /inheritance:r /grant:r <your user>:F).",
              file=sys.stderr)


def _is_private(path: Path) -> bool:
    """Whether only the owner can read the file, as far as its mode tells."""
    return os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


def _load_envelope_json(path: Path) -> SignedExportEnvelope:
    """Load and validate a detached signature envelope JSON file."""
    raw_text = path.read_text(encoding="utf-8")
    if contains_private_key_material(raw_text):
        raise ValueError("Private key material is forbidden in signature envelope files.")
    parsed = json.loads(raw_text)
    return SignedExportEnvelope.from_dict(parsed)


def _cmd_verify(args: argparse.Namespace) -> int:
    """Verify a payload file against a detached signature envelope and trust store."""
    payload_bytes = Path(args.payload).read_bytes()
    envelope = _load_envelope_json(Path(args.signature))
    trust_store = TrustStore.load_json(Path(args.trust_store))
    result = verify_export_bytes(
        payload_bytes,
        envelope,
        trust_store,
        expected_consumer_id=args.consumer,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"{result.status}: {result.reason_code} — {result.message}")
    if result.status == STATUS_VERIFIED:
        return 0
    if result.status == STATUS_UNVERIFIED:
        return 2
    return 1


def _cmd_sign(args: argparse.Namespace) -> int:
    """Sign raw payload bytes using an existing private key file."""
    key_path = Path(args.key_file)
    if not key_path.is_file():
        print(f"error: private key file not found: {key_path}", file=sys.stderr)
        return 1
    passphrase = _read_passphrase_from_env(args.passphrase_env)
    private_key = load_private_key_from_pem(key_path.read_bytes(), passphrase=passphrase)
    trust_store = TrustStore.load_json(Path(args.trust_store)) if args.trust_store else None
    payload_bytes = Path(args.payload).read_bytes()
    envelope = sign_export_bytes(
        payload_bytes,
        private_key=private_key,
        key_id=args.key_id,
        consumer_id=args.consumer,
        trust_store=trust_store,
    )
    out_text = json.dumps(envelope.to_dict(), indent=2, sort_keys=True) + "\n"
    Path(args.out).write_text(out_text, encoding="utf-8")
    print(f"signed: key_id={envelope.key_id} consumer_id={envelope.consumer_id} out={args.out}")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    """Provision a new Ed25519 keypair and append only public metadata to the trust store."""
    passphrase = _read_passphrase_from_env(args.passphrase_env)
    trust_path = Path(args.trust_store)
    trust_store = TrustStore.load_json(trust_path) if trust_path.exists() else TrustStore()
    private_pem, metadata = generate_signing_keypair(
        key_id=args.key_id,
        consumer_id=args.consumer,
        not_after=args.not_after,
        passphrase=passphrase,
    )
    trust_store.add_key(metadata)
    _write_private_key_file(Path(args.private_out), private_pem)
    trust_store.save_json(trust_path)
    print(
        f"generated: key_id={metadata.key_id} consumer_id={metadata.consumer_id} "
        f"fingerprint={metadata.fingerprint_sha256}"
    )
    return 0


def _cmd_rotate(args: argparse.Namespace) -> int:
    """Rotate an active key to a new active key for the same consumer."""
    passphrase = _read_passphrase_from_env(args.passphrase_env)
    trust_path = Path(args.trust_store)
    trust_store = TrustStore.load_json(trust_path)
    private_pem, new_metadata = generate_signing_keypair(
        key_id=args.new_key_id,
        consumer_id=args.consumer,
        passphrase=passphrase,
    )
    trust_store.rotate_key(args.old_key_id, new_metadata)
    _write_private_key_file(Path(args.private_out), private_pem)
    trust_store.save_json(trust_path)
    print(
        f"rotated: old_key_id={args.old_key_id} new_key_id={new_metadata.key_id} "
        f"consumer_id={new_metadata.consumer_id}"
    )
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    """Revoke a key in the public trust store with a documented reason."""
    trust_path = Path(args.trust_store)
    trust_store = TrustStore.load_json(trust_path)
    revoked = trust_store.revoke_key(args.key_id, reason=args.reason)
    trust_store.save_json(trust_path)
    print(f"revoked: key_id={revoked.key_id} revoked_at={revoked.revoked_at}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the standalone export signature CLI."""
    parser = argparse.ArgumentParser(
        description="Provision, sign, verify, rotate, and revoke CTIParsor export signatures (#692)."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_verify = subparsers.add_parser("verify", help="Verify an export bundle signature.")
    p_verify.add_argument("--payload", required=True, help="Path to the exact raw export file.")
    p_verify.add_argument("--signature", required=True, help="Path to the detached signature JSON.")
    p_verify.add_argument("--trust-store", required=True, help="Path to the public trust store JSON.")
    p_verify.add_argument("--consumer", help="Expected consumer_id bound to the signature.")
    p_verify.add_argument("--json", action="store_true", help="Emit VerificationResult as JSON.")
    p_verify.set_defaults(func=_cmd_verify)

    p_sign = subparsers.add_parser("sign", help="Sign an export file with an existing private key.")
    p_sign.add_argument("--payload", required=True, help="Path to the exact raw export file.")
    p_sign.add_argument("--key-file", required=True, help="Path to an existing Ed25519 private key PEM.")
    p_sign.add_argument("--key-id", required=True, help="Key identifier matching the trust store.")
    p_sign.add_argument("--consumer", required=True, help="Consumer identifier bound to the signature.")
    p_sign.add_argument("--out", required=True, help="Output path for the detached signature JSON.")
    p_sign.add_argument("--trust-store", help="Optional trust store JSON to enforce active-key checks.")
    p_sign.add_argument("--passphrase-env", help="Name of env var containing private key passphrase.")
    p_sign.set_defaults(func=_cmd_sign)

    p_keygen = subparsers.add_parser("keygen", help="Generate a new Ed25519 signing keypair.")
    p_keygen.add_argument("--key-id", required=True, help="Unique key identifier.")
    p_keygen.add_argument("--consumer", required=True, help="Consumer identifier bound to this key.")
    p_keygen.add_argument("--private-out", required=True, help="Output path for private key PEM (0600).")
    p_keygen.add_argument("--trust-store", required=True, help="Trust store JSON to create or update.")
    p_keygen.add_argument("--passphrase-env", help="Name of env var containing backup encryption passphrase.")
    p_keygen.add_argument("--not-after", help="Optional UTC ISO-8601 expiry timestamp.")
    p_keygen.set_defaults(func=_cmd_keygen)

    p_rotate = subparsers.add_parser("rotate", help="Rotate an active key to a new keypair.")
    p_rotate.add_argument("--old-key-id", required=True, help="Currently active key identifier to retire.")
    p_rotate.add_argument("--new-key-id", required=True, help="New active key identifier.")
    p_rotate.add_argument("--consumer", required=True, help="Consumer identifier shared by old and new keys.")
    p_rotate.add_argument("--private-out", required=True, help="Output path for new private key PEM (0600).")
    p_rotate.add_argument("--trust-store", required=True, help="Trust store JSON to update.")
    p_rotate.add_argument("--passphrase-env", help="Name of env var containing backup encryption passphrase.")
    p_rotate.set_defaults(func=_cmd_rotate)

    p_revoke = subparsers.add_parser("revoke", help="Revoke a signing key in the trust store.")
    p_revoke.add_argument("--key-id", required=True, help="Key identifier to revoke.")
    p_revoke.add_argument("--reason", required=True, help="Human-readable revocation reason.")
    p_revoke.add_argument("--trust-store", required=True, help="Trust store JSON to update.")
    p_revoke.set_defaults(func=_cmd_revoke)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch the requested export signing command."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, json.JSONDecodeError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
