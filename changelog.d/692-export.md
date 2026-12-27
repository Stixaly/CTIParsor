- **An export can be signed (#692).** With a signing key configured (`EXPORT_SIGNING_KEY_FILE`), the review page offers a
  signed download: a ZIP with the STIX bundle and its Ed25519 signature, which a recipient checks with
  `scripts/verify_export_signature.py`. Without a key, nothing changes.
