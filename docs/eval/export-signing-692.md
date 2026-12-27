# Export Signing and Key Lifecycle Specification (#692)

This document specifies CTIParsor's standalone cryptographic export signing
module (`pipeline/export_signing.py`) and independent verifier CLI
(`scripts/verify_export_signature.py`), using Ed25519 signatures via
`cryptography`.

See [security.md](../security.md) for CTIParsor's security notes and
[support-policy.md](../support-policy.md) for the stable surfaces that this
specification leaves unchanged.

## Guarantees and non-guarantees

A valid signature envelope proves:

- **Byte-for-byte integrity:** the downloaded bytes are identical to the bytes
  that were signed.
- **Origin under trust in the signing key:** the signature was created by the
  Ed25519 private key matching the public key recorded in the consumer's trust
  store for the claimed `key_id` and `consumer_id`.

A valid signature **does not guarantee extraction quality**. Every emitted
`SignedExportEnvelope` carries this reminder verbatim in its `note` field:

> Proves integrity and origin under trust in the signing key; does not guarantee
> extraction quality.

## Signed input format (exact bytes)

CTIParsor signs domain-separated metadata concatenated directly with the raw
export bytes (`build_signing_input`):

```text
ctiparsor-export-signature/1
key_id=<key_id>
consumer_id=<consumer_id>
signed_at=<UTC ISO-8601 timestamp>
payload_sha256=<lowercase hex sha256 of raw payload_bytes>
payload_bytes_len=<decimal byte length of raw payload_bytes>
<exact raw payload_bytes>
```

Because the signature covers exact raw bytes without JSON canonicalization, any
transformation during download or storage — pretty-printing, whitespace
changes, key reordering, newline conversion, or encoding changes — fails
verification with `status="refused"` and
`reason_code="payload_tampered_or_transformed"`.

## Detached signature envelope (`ctiparsor-export-signature/1`)

`SignedExportEnvelope` is serialized as JSON with these fields:

- `schema_version`: `"ctiparsor-export-signature/1"`
- `algorithm`: `"Ed25519"`
- `key_id`: identifier of the signing key in the trust store
- `consumer_id`: identifier of the intended consumer bound to the key
- `signed_at`: UTC ISO-8601 signing timestamp
- `payload_sha256`: lowercase hex SHA-256 of the raw export bytes
- `payload_bytes_len`: exact byte length of the raw export bytes
- `canonical_domain`: `"ctiparsor-export-signature/1"`
- `signature_b64`: standard base64-encoded 64-byte Ed25519 signature
- `note`: integrity/origin disclaimer (never an extraction-quality guarantee)

## Trust store distribution and key binding

Consumers verify exports against an out-of-band public trust store JSON
document (`schema_version`: `"ctiparsor-trust-store/1"`). Each entry is a
`SigningKeyMetadata` object bound to a single `key_id` and `consumer_id`:

- `key_id`, `algorithm` (`"Ed25519"`), `consumer_id`
- `status`: `"active"`, `"retired"` (`not_after` required), or `"revoked"`
- `created_at`, `not_before`, `not_after` (optional UTC expiry)
- `revoked_at`, `revocation_reason` (required when `status == "revoked"`)
- `public_key_pem`, `fingerprint_sha256`

Trust stores contain **only public metadata**. Both `TrustStore` and
`SignedExportEnvelope` reject private key material on load and serialization.

## Key lifecycle

No function in `pipeline/export_signing.py` or
`scripts/verify_export_signature.py` generates signing keys implicitly.

1. **Provisioning (`generate_signing_keypair` / `keygen`):** operators generate
   an Ed25519 keypair explicitly for a `key_id` and `consumer_id`. When a
   passphrase is provided (or passed via `--passphrase-env`), the PKCS#8 PEM is
   encrypted with `BestAvailableEncryption(passphrase)` for protected backup.
   The CLI writes private keys with file mode `0o600`, and prints a warning when the
   system does not apply it (Windows, some mounted drives).
2. **Active signing (`sign_export_bytes` / `sign`):** when a `TrustStore` is
   supplied, signing verifies that the key exists, matches `consumer_id`,
   matches the public key derived from the private key, has status `"active"`,
   and that `signed_at` falls inside `[not_before, not_after]`.
3. **Rotation (`rotate_key` / `rotate`):** rotating an active key marks the old
   key `"retired"` (capping `not_after` at `retired_at` if earlier) and
   registers a new `"active"` key for the same `consumer_id`. A retired key
   cannot sign new exports (`ValueError`), but it **can still verify
   historical bundles** signed inside its validity window.
4. **Revocation (`revoke_key` / `revoke`):** revoking a key marks it
   `"revoked"` with `revoked_at` and `revocation_reason`. Verification refuses
   bundles signed by a revoked key with `reason_code="key_revoked"`, including
   historical bundles.

When signing is unconfigured, `sign_export_or_unverified` returns
`status="unverified"` (`reason_code="signing_not_configured"`) by default, or
`status="refused"` when `require_signed=True`.

## Verification statuses and reason codes

| `status` | `valid` | CLI exit code | Meaning / common `reason_code` values |
| --- | --- | --- | --- |
| `verified` | `true` | `0` | `signature_valid` |
| `unverified` | `false` | `2` | `unknown_key_id`, `signing_not_configured` |
| `refused` | `false` | `1` | `payload_tampered_or_transformed`, `wrong_signer_consumer`, `key_revoked`, `signed_outside_validity_window`, `invalid_signature`, `unsupported_schema_version`, `unsupported_algorithm`, `unsupported_canonical_domain`, `invalid_signed_at`, `invalid_reference_time` |

## Standalone CLI usage

```bash
# 1. Provision an encrypted Ed25519 keypair and public trust store
export CTI_SIGN_PASS="operator-managed-passphrase"
python3 scripts/verify_export_signature.py keygen \
  --key-id opencti-2026-q4 \
  --consumer opencti-prod \
  --private-out /secure/opencti-2026-q4.pem \
  --trust-store /secure/trust-store.json \
  --passphrase-env CTI_SIGN_PASS

# 2. Sign an exact export file
python3 scripts/verify_export_signature.py sign \
  --payload export_bundle.json \
  --key-file /secure/opencti-2026-q4.pem \
  --key-id opencti-2026-q4 \
  --consumer opencti-prod \
  --trust-store /secure/trust-store.json \
  --passphrase-env CTI_SIGN_PASS \
  --out export_bundle.sig.json

# 3. Verify independently (exit 0=verified, 2=unverified, 1=refused/error)
python3 scripts/verify_export_signature.py verify \
  --payload export_bundle.json \
  --signature export_bundle.sig.json \
  --trust-store /secure/trust-store.json \
  --consumer opencti-prod \
  --json

# 4. Rotate to a new key (old key becomes retired, still verifies historical bundles)
python3 scripts/verify_export_signature.py rotate \
  --old-key-id opencti-2026-q4 \
  --new-key-id opencti-2027-q1 \
  --consumer opencti-prod \
  --private-out /secure/opencti-2027-q1.pem \
  --trust-store /secure/trust-store.json \
  --passphrase-env CTI_SIGN_PASS

# 5. Revoke a compromised key
python3 scripts/verify_export_signature.py revoke \
  --key-id opencti-2026-q4 \
  --reason "suspected host compromise" \
  --trust-store /secure/trust-store.json
```

## Secret hygiene

`contains_private_key_material(payload)` recursively inspects strings, bytes,
mappings (keys and values), sequences, sets, and dataclasses for PEM private
key headers (`PRIVATE KEY`). It is enforced across `SigningKeyMetadata`,
`SignedExportEnvelope`, `VerificationResult`, and `TrustStore` load/save paths.
Key-loading errors never echo PEM contents or passphrases.

## Signed export from the application

Once the installation has a key, an analyst downloads a signed export:

1. Create the key and the trust store with `keygen` (above), then set `EXPORT_SIGNING_KEY_FILE`, `EXPORT_SIGNING_KEY_ID`,
   `EXPORT_SIGNING_TRUST_STORE` and, for an encrypted key, `EXPORT_SIGNING_PASSPHRASE_FILE`
   ([configuration](../configuration.md#signed-exports-692)).
2. In the review page of a completed report, **Signed** downloads a ZIP. A script calls
   `GET /api/jobs/{id}/bundle/signed`, with `?mode=reviewed_only` or `?mode=human_only` for the other exports.
3. Give the recipient the **trust store** by a channel other than the export: it holds public keys only.
4. The recipient extracts the ZIP and checks the file as it is:

```bash
python3 scripts/verify_export_signature.py verify \
  --payload report_stix.json \
  --signature report_stix.sig.json \
  --trust-store trust-store.json
```

The files are read at each export: after `rotate` or `revoke`, change the settings that name the key; the key itself needs no
restart. A retired, revoked or expired key signs nothing (503). A bundle older than the review is not signed either (409).

## Explicit limits

- **No implicit key creation:** missing signing configuration produces
  `RuntimeError` (`signing_not_configured: ...`) or an `unverified`/`refused` result.
- **Only the signed download is signed:** the other downloads and the pushes to OpenCTI and TAXII carry no signature.
- **No revocation list distribution service:** operators distribute updated
  public trust store JSON files out of band.
