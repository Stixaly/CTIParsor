"""Tests for cryptographic export signing and key lifecycle (#692)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from pipeline.export_signing import (
    ENVELOPE_NOTE,
    SIGNATURE_SCHEMA_VERSION,
    STATUS_REFUSED,
    STATUS_UNVERIFIED,
    STATUS_VERIFIED,
    ExportSigningError,
    KeyLifecycleError,
    SignedExportEnvelope,
    SigningNotConfiguredError,
    TrustStore,
    contains_private_key_material,
    generate_signing_keypair,
    load_private_key_from_pem,
    sign_export_bytes,
    sign_export_or_unverified,
    verify_export_bytes,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "verify_export_signature.py"


def _make_store_and_key(
    key_id: str = "key-2026-01",
    consumer_id: str = "opencti-prod",
    *,
    created_at: str = "2026-10-01T00:00:00Z",
    not_before: str = "2026-10-01T00:00:00Z",
    not_after: str | None = "2026-12-31T23:59:59Z",
    passphrase: bytes | None = None,
) -> tuple[bytes, TrustStore, object]:
    private_pem, meta = generate_signing_keypair(
        key_id=key_id,
        consumer_id=consumer_id,
        created_at=created_at,
        not_before=not_before,
        not_after=not_after,
        passphrase=passphrase,
    )
    store = TrustStore()
    store.add_key(meta)
    return private_pem, store, meta


def test_sign_and_verify_roundtrip() -> None:
    payload = b'{"type":"bundle","id":"bundle--1","objects":[]}'
    private_pem, store, _meta = _make_store_and_key()
    private_key = load_private_key_from_pem(private_pem)

    envelope = sign_export_bytes(
        payload,
        private_key=private_key,
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-11-15T12:00:00Z",
        trust_store=store,
    )
    assert envelope.schema_version == SIGNATURE_SCHEMA_VERSION
    assert envelope.algorithm == "Ed25519"
    assert envelope.note == ENVELOPE_NOTE
    assert "does not guarantee extraction quality" in envelope.note

    # JSON roundtrip of envelope and trust store.
    reloaded_env = SignedExportEnvelope.from_dict(json.loads(json.dumps(envelope.to_dict())))
    reloaded_store = TrustStore.from_dict(json.loads(json.dumps(store.to_dict())))

    result = verify_export_bytes(
        payload,
        reloaded_env,
        reloaded_store,
        expected_consumer_id="opencti-prod",
        reference_time="2026-11-16T00:00:00Z",
    )
    assert result.status == STATUS_VERIFIED
    assert result.valid is True
    assert result.reason_code == "signature_valid"
    assert result.key_id == "key-2026-01"
    assert result.consumer_id == "opencti-prod"


def test_payload_tampering_refused() -> None:
    payload = b'{"type":"bundle","id":"bundle--1","objects":[{"id":"a"}]}'
    tampered = b'{"type":"bundle","id":"bundle--1","objects":[{"id":"b"}]}'
    private_pem, store, _meta = _make_store_and_key()
    private_key = load_private_key_from_pem(private_pem)
    envelope = sign_export_bytes(
        payload,
        private_key=private_key,
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-11-15T12:00:00Z",
        trust_store=store,
    )

    result = verify_export_bytes(tampered, envelope, store, expected_consumer_id="opencti-prod")
    assert result.status == STATUS_REFUSED
    assert result.valid is False
    assert result.reason_code == "payload_tampered_or_transformed"


@pytest.mark.parametrize(
    "transformed",
    [
        json.dumps({"id": "bundle--1", "objects": [], "type": "bundle"}).encode("utf-8"),  # key reorder
        json.dumps({"type": "bundle", "id": "bundle--1", "objects": []}, indent=2).encode("utf-8"),  # pretty print
        b'{"type":"bundle","id":"bundle--1","objects":[]}\n',  # trailing newline
    ],
)
def test_download_transformation_refused(transformed: bytes) -> None:
    original = b'{"type":"bundle","id":"bundle--1","objects":[]}'
    private_pem, store, _meta = _make_store_and_key()
    private_key = load_private_key_from_pem(private_pem)
    envelope = sign_export_bytes(
        original,
        private_key=private_key,
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-11-15T12:00:00Z",
        trust_store=store,
    )

    result = verify_export_bytes(transformed, envelope, store, expected_consumer_id="opencti-prod")
    assert result.status == STATUS_REFUSED
    assert result.valid is False
    assert result.reason_code == "payload_tampered_or_transformed"


def test_wrong_signer_consumer_refused() -> None:
    payload = b'{"type":"bundle","id":"bundle--1"}'
    private_pem, store, _meta = _make_store_and_key(key_id="k1", consumer_id="consumer-a")
    private_key = load_private_key_from_pem(private_pem)
    envelope = sign_export_bytes(
        payload,
        private_key=private_key,
        key_id="k1",
        consumer_id="consumer-a",
        signed_at="2026-11-15T12:00:00Z",
        trust_store=store,
    )

    # Expected consumer mismatch.
    res_expected = verify_export_bytes(payload, envelope, store, expected_consumer_id="consumer-b")
    assert res_expected.status == STATUS_REFUSED
    assert res_expected.valid is False
    assert res_expected.reason_code == "wrong_signer_consumer"

    # Envelope claiming consumer-b while signed by key bound to consumer-a.
    priv_b, _meta_b = generate_signing_keypair(key_id="k2", consumer_id="consumer-b")
    forged_env = sign_export_bytes(
        payload,
        private_key=load_private_key_from_pem(priv_b),
        key_id="k1",
        consumer_id="consumer-b",
        signed_at="2026-11-15T12:00:00Z",
    )
    res_key_binding = verify_export_bytes(payload, forged_env, store, expected_consumer_id="consumer-b")
    assert res_key_binding.status == STATUS_REFUSED
    assert res_key_binding.valid is False
    assert res_key_binding.reason_code == "wrong_signer_consumer"


def test_key_rotation_retires_old_key_and_preserves_historical_verification() -> None:
    payload_old = b'{"bundle":"historical"}'
    payload_new = b'{"bundle":"current"}'
    old_pem, store, _old_meta = _make_store_and_key(
        key_id="key-old",
        consumer_id="opencti-prod",
        created_at="2026-09-01T00:00:00Z",
        not_before="2026-09-01T00:00:00Z",
        not_after="2027-09-01T00:00:00Z",
    )
    old_priv = load_private_key_from_pem(old_pem)
    old_env = sign_export_bytes(
        payload_old,
        private_key=old_priv,
        key_id="key-old",
        consumer_id="opencti-prod",
        signed_at="2026-10-15T10:00:00Z",
        trust_store=store,
    )

    new_pem, new_meta = generate_signing_keypair(
        key_id="key-new",
        consumer_id="opencti-prod",
        created_at="2026-11-01T00:00:00Z",
        not_before="2026-11-01T00:00:00Z",
        not_after="2027-11-01T00:00:00Z",
    )
    retired = store.rotate_key("key-old", new_meta, retired_at="2026-11-01T00:00:00Z")
    assert retired.status == "retired"

    # Retired key can NO longer sign new exports.
    with pytest.raises(KeyLifecycleError, match="retired"):
        sign_export_bytes(
            payload_new,
            private_key=old_priv,
            key_id="key-old",
            consumer_id="opencti-prod",
            signed_at="2026-11-02T00:00:00Z",
            trust_store=store,
        )

    # Retired key CAN still verify historical bundle signed inside its validity window.
    hist_result = verify_export_bytes(payload_old, old_env, store, expected_consumer_id="opencti-prod")
    assert hist_result.status == STATUS_VERIFIED
    assert hist_result.valid is True

    # New active key signs and verifies new exports.
    new_priv = load_private_key_from_pem(new_pem)
    new_env = sign_export_bytes(
        payload_new,
        private_key=new_priv,
        key_id="key-new",
        consumer_id="opencti-prod",
        signed_at="2026-11-02T00:00:00Z",
        trust_store=store,
    )
    new_result = verify_export_bytes(payload_new, new_env, store, expected_consumer_id="opencti-prod")
    assert new_result.status == STATUS_VERIFIED
    assert new_result.valid is True


def test_key_revocation_refused_even_for_historical_bundle() -> None:
    payload = b'{"bundle":"before-revocation"}'
    private_pem, store, _meta = _make_store_and_key()
    private_key = load_private_key_from_pem(private_pem)
    envelope = sign_export_bytes(
        payload,
        private_key=private_key,
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-10-15T12:00:00Z",
        trust_store=store,
    )

    store.revoke_key("key-2026-01", revoked_at="2026-11-01T00:00:00Z", reason="key compromised")
    result = verify_export_bytes(payload, envelope, store, expected_consumer_id="opencti-prod")
    assert result.status == STATUS_REFUSED
    assert result.valid is False
    assert result.reason_code == "key_revoked"
    assert "key compromised" in result.message


def test_signed_outside_validity_window_refused() -> None:
    payload = b'{"bundle":"window-test"}'
    private_pem, store, _meta = _make_store_and_key(
        created_at="2026-10-01T00:00:00Z",
        not_before="2026-10-01T00:00:00Z",
        not_after="2026-11-01T00:00:00Z",
    )
    private_key = load_private_key_from_pem(private_pem)

    # Signed before not_before (without passing trust_store to sign).
    early_env = sign_export_bytes(
        payload,
        private_key=private_key,
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-09-30T23:59:59Z",
    )
    early_res = verify_export_bytes(payload, early_env, store)
    assert early_res.status == STATUS_REFUSED
    assert early_res.valid is False
    assert early_res.reason_code == "signed_outside_validity_window"

    # Signed after not_after.
    late_env = sign_export_bytes(
        payload,
        private_key=private_key,
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-11-02T00:00:00Z",
    )
    late_res = verify_export_bytes(payload, late_env, store)
    assert late_res.status == STATUS_REFUSED
    assert late_res.valid is False
    assert late_res.reason_code == "signed_outside_validity_window"


def test_unknown_key_returns_unverified() -> None:
    payload = b'{"bundle":"unknown"}'
    private_pem, _meta = generate_signing_keypair(key_id="untrusted-key", consumer_id="opencti-prod")
    envelope = sign_export_bytes(
        payload,
        private_key=load_private_key_from_pem(private_pem),
        key_id="untrusted-key",
        consumer_id="opencti-prod",
        signed_at="2026-11-15T12:00:00Z",
    )

    result = verify_export_bytes(payload, envelope, TrustStore())
    assert result.status == STATUS_UNVERIFIED
    assert result.valid is False
    assert result.reason_code == "unknown_key_id"


def test_missing_key_config_never_creates_key_implicitly() -> None:
    payload = b'{"bundle":"unsigned"}'
    with pytest.raises(SigningNotConfiguredError):
        sign_export_bytes(payload, private_key=None, key_id=None, consumer_id=None)

    env_opt, res_opt = sign_export_or_unverified(payload, require_signed=False)
    assert env_opt is None
    assert res_opt.status == STATUS_UNVERIFIED
    assert res_opt.valid is False
    assert res_opt.reason_code == "signing_not_configured"

    env_req, res_req = sign_export_or_unverified(payload, require_signed=True)
    assert env_req is None
    assert res_req.status == STATUS_REFUSED
    assert res_req.valid is False
    assert res_req.reason_code == "signing_not_configured"


def test_encrypted_private_key_backup_and_error_hygiene() -> None:
    secret_pass = b"correct-horse-battery-staple"
    wrong_pass = b"wrong-passphrase"
    private_pem, _store, _meta = _make_store_and_key(passphrase=secret_pass)
    assert b"ENCRYPTED PRIVATE KEY" in private_pem

    # Correct passphrase loads cleanly.
    loaded = load_private_key_from_pem(private_pem, passphrase=secret_pass)
    assert loaded is not None

    # Wrong passphrase raises cleanly without leaking PEM or passphrase.
    with pytest.raises(KeyLifecycleError) as exc_info:
        load_private_key_from_pem(private_pem, passphrase=wrong_pass)
    msg = str(exc_info.value)
    assert not contains_private_key_material(msg)
    assert secret_pass.decode() not in msg
    assert wrong_pass.decode() not in msg

    # Non-Ed25519 private key (RSA) is refused cleanly.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with pytest.raises(KeyLifecycleError, match="only Ed25519"):
        load_private_key_from_pem(rsa_pem)


def test_secret_hygiene_guards() -> None:
    payload = b'{"bundle":"clean"}'
    private_pem, store, _meta = _make_store_and_key()
    envelope = sign_export_bytes(
        payload,
        private_key=load_private_key_from_pem(private_pem),
        key_id="key-2026-01",
        consumer_id="opencti-prod",
        signed_at="2026-11-15T12:00:00Z",
        trust_store=store,
    )
    result = verify_export_bytes(payload, envelope, store, expected_consumer_id="opencti-prod")

    assert contains_private_key_material(store.to_dict()) is False
    assert contains_private_key_material(envelope.to_dict()) is False
    assert contains_private_key_material(result.to_dict()) is False
    assert contains_private_key_material(private_pem) is True
    assert contains_private_key_material({"nested": [{"pem": private_pem.decode("ascii")}]}) is True
    assert contains_private_key_material({private_pem.decode("ascii"): "value"}) is True

    # TrustStore refuses injected private key material.
    poisoned = store.to_dict()
    poisoned["keys"][0]["public_key_pem"] = private_pem.decode("ascii")
    with pytest.raises(ExportSigningError, match="Private key material"):
        TrustStore.from_dict(poisoned)


def _run_cli(*args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(CLI_SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_cli_full_lifecycle_and_exit_codes(tmp_path: Path) -> None:
    payload_path = tmp_path / "bundle.json"
    payload_path.write_bytes(b'{"type":"bundle","id":"bundle--cli","objects":[]}')
    trust_path = tmp_path / "trust.json"
    priv1 = tmp_path / "key1.pem"
    priv2 = tmp_path / "key2.pem"
    sig1 = tmp_path / "bundle.sig.json"
    env_extra = {"TEST_SIGN_PASS": "cli-backup-passphrase"}

    # 1. keygen creates 0600 encrypted key and public-only trust store.
    r_keygen = _run_cli(
        "keygen",
        "--key-id",
        "cli-k1",
        "--consumer",
        "opencti-cli",
        "--private-out",
        str(priv1),
        "--trust-store",
        str(trust_path),
        "--passphrase-env",
        "TEST_SIGN_PASS",
        "--not-after",
        "2030-01-01T00:00:00Z",
        env_extra=env_extra,
    )
    assert r_keygen.returncode == 0, r_keygen.stderr
    assert "cli-backup-passphrase" not in r_keygen.stdout
    assert "cli-backup-passphrase" not in r_keygen.stderr
    assert contains_private_key_material(trust_path.read_text(encoding="utf-8")) is False
    if os.name == "posix":
        assert stat.S_IMODE(priv1.stat().st_mode) == 0o600

    # 2. sign refuses when key file does not exist (never creates implicitly).
    r_missing = _run_cli(
        "sign",
        "--payload",
        str(payload_path),
        "--key-file",
        str(tmp_path / "does-not-exist.pem"),
        "--key-id",
        "cli-k1",
        "--consumer",
        "opencti-cli",
        "--out",
        str(sig1),
    )
    assert r_missing.returncode == 1

    # 3. sign succeeds with existing key and passphrase env var.
    r_sign = _run_cli(
        "sign",
        "--payload",
        str(payload_path),
        "--key-file",
        str(priv1),
        "--key-id",
        "cli-k1",
        "--consumer",
        "opencti-cli",
        "--trust-store",
        str(trust_path),
        "--passphrase-env",
        "TEST_SIGN_PASS",
        "--out",
        str(sig1),
        env_extra=env_extra,
    )
    assert r_sign.returncode == 0, r_sign.stderr
    assert contains_private_key_material(sig1.read_text(encoding="utf-8")) is False

    # 4. verify returns 0 (verified).
    r_ok = _run_cli(
        "verify",
        "--payload",
        str(payload_path),
        "--signature",
        str(sig1),
        "--trust-store",
        str(trust_path),
        "--consumer",
        "opencti-cli",
        "--json",
    )
    assert r_ok.returncode == 0, r_ok.stderr
    parsed_ok = json.loads(r_ok.stdout)
    assert parsed_ok["status"] == STATUS_VERIFIED
    assert parsed_ok["valid"] is True

    # 5. verify against empty trust store returns 2 (unverified).
    empty_trust = tmp_path / "empty-trust.json"
    TrustStore().save_json(empty_trust)
    r_unverified = _run_cli(
        "verify",
        "--payload",
        str(payload_path),
        "--signature",
        str(sig1),
        "--trust-store",
        str(empty_trust),
        "--json",
    )
    assert r_unverified.returncode == 2
    assert json.loads(r_unverified.stdout)["reason_code"] == "unknown_key_id"

    # 6. verify tampered payload returns 1 (refused).
    tampered = tmp_path / "tampered.json"
    tampered.write_bytes(b'{"type":"bundle","id":"bundle--cli","objects":[]}\n')
    r_tampered = _run_cli(
        "verify",
        "--payload",
        str(tampered),
        "--signature",
        str(sig1),
        "--trust-store",
        str(trust_path),
        "--json",
    )
    assert r_tampered.returncode == 1
    assert json.loads(r_tampered.stdout)["reason_code"] == "payload_tampered_or_transformed"

    # 7. rotate retires cli-k1 and creates cli-k2; historical sig1 still verifies (exit 0).
    r_rotate = _run_cli(
        "rotate",
        "--old-key-id",
        "cli-k1",
        "--new-key-id",
        "cli-k2",
        "--consumer",
        "opencti-cli",
        "--private-out",
        str(priv2),
        "--trust-store",
        str(trust_path),
        "--passphrase-env",
        "TEST_SIGN_PASS",
        env_extra=env_extra,
    )
    assert r_rotate.returncode == 0, r_rotate.stderr
    if os.name == "posix":
        assert stat.S_IMODE(priv2.stat().st_mode) == 0o600

    r_after_rotate = _run_cli(
        "verify",
        "--payload",
        str(payload_path),
        "--signature",
        str(sig1),
        "--trust-store",
        str(trust_path),
    )
    assert r_after_rotate.returncode == 0

    # 8. revoke cli-k1 causes verify to return 1 (refused / key_revoked).
    r_revoke = _run_cli(
        "revoke",
        "--key-id",
        "cli-k1",
        "--reason",
        "scheduled compromise drill",
        "--trust-store",
        str(trust_path),
    )
    assert r_revoke.returncode == 0, r_revoke.stderr

    r_after_revoke = _run_cli(
        "verify",
        "--payload",
        str(payload_path),
        "--signature",
        str(sig1),
        "--trust-store",
        str(trust_path),
        "--json",
    )
    assert r_after_revoke.returncode == 1
    assert json.loads(r_after_revoke.stdout)["reason_code"] == "key_revoked"
