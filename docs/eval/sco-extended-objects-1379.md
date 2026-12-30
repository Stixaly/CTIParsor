# Extended SCO Objects Offline Evaluation Harness (#1379)

`evaluation/sco_extended_objects_eval.py` and
`scripts/eval_sco_extended_objects.py` provide a standalone, pure-stdlib
offline evaluation harness for issue `#1379` (producing `email-message`,
`x509-certificate`, and `software` SCOs, plus optional `tool_version`
extraction). See also [README.md](README.md),
[host-artifacts-974.md](host-artifacts-974.md),
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0066](../adr/0066-stix-ids-are-opencti-standard-ids.md), and
[ADR-0124](../adr/0124-mutexes-and-command-lines-are-extracted-on-request.md).

> **Important:** This harness runs strictly **offline** on synthetic fixtures
> (`source="synthetic_offline_fixture"`, `network_calls_made=0`,
> `real_llm_executed=False`). It does not modify `pipeline/*`, `api/*`,
> `frontend/`, or `contract/`. All four modeled extraction flags remain
> **default-off** (`False`) until annotated gold evaluation justifies enabling
> each phase.

## Current repository baseline (read-only AST inspection)

- `pipeline/stage2_extraction.py` defines `_NON_FILE_LABELS` as
  `commit`, `guid`, `imphash`, `ja3`, `ja3s`, `ja4`, `ssdeep`, `tlsh`, and
  `uuid`. It contains no certificate or thumbprint exclusion label, so
  certificate thumbprints risk being misclassified as file hashes.
- `pipeline/stage4_stix_mapping.py` lists `software` in
  `_OBSERVABLE_SCO_TYPES` without emitting `stix2.Software`, and does not list
  or emit `email-message` (`stix2.EmailMessage`) or `x509-certificate`
  (`stix2.X509Certificate`).
- `pipeline/stage4_stix_mapping.py` constructs `stix2.Tool(name=n, id=i)`
  without setting `tool_version`.

## Phased evaluation order (all default-off)

1. `email-message` (`extract_email_message=False`): subject, RFC 2606 sender
   (`from_ref`), and optional attachment filename link (`body_multipart`).
2. `x509-certificate` (`extract_x509_certificate=False`): serial number,
   subject DN, and thumbprint (SHA-1 / SHA-256) strictly separated from file
   hashes.
3. `software` (`extract_software=False`): product and version pairs with
   optional explicit, unnegated same-clause CVE linkage.
4. `tool-version` (`extract_tool_version=False`, optional): explicit version
   anchored to a tool name; version-less tool mentions never trigger guessing.

## Exclusion boundaries (`#974` and `#973`)

The following `#974` artifact classes are scanned only to prove they remain
excluded from `#1379` emission (`out_of_scope_974_emitted=0`):

- `mutex`
- `command_line`
- `crypto_wallet`
- `user_agent`
- `scheduled_task`
- `ja3`

Non-file digest labels from `#973` (`imphash`, `ja3`, `ja3s`, `ja4`, `commit`,
`guid`, `uuid`, `ssdeep`, `tlsh`) are likewise refused by the file-hash
separator.

## Evaluation invariants

1. **Verbatim quote and span grounding.** Every extracted candidate satisfies
   `text[span_start:span_end] == quote`.
2. **RFC 2606 fixture hygiene.** Only `example.com`, `example.org`,
   `example.net` (and their subdomains) and `.example`, `.test`, `.invalid`,
   `.localhost` sender domains are eligible for emission; non-RFC-2606 addresses
   are suppressed with `suppression_reason="non_rfc2606_address"`.
3. **Zero certificate-thumbprint-as-file-hash leakage.** Proximity between a
   certificate thumbprint and a file hash is resolved strictly by the nearest
   same-clause label preceding each digest; any overlap with known certificate
   thumbprints increments `cert_thumbprint_as_file_hash_leakage` (must be `0`).
4. **Negation and hypothetical suppression.** Negated or simulated email
   descriptions remain unemitted (`emitted=False`,
   `suppression_reason="negated_or_hypothetical"`). Negated CVE claims never
   link to `software` objects.
5. **No version guessing.** Version-less tool mentions produce zero
   `tool_version` entries.
6. **Deterministic STIX 2.1 projection.** UUIDv5 IDs under the OASIS SCO
   namespace (`00abedb4-aa42-466c-9c01-fed23315a9b7`) match across repeated
   passes and seed-shuffled scenario ordering with zero collisions. `tool`
   objects retain OpenCTI-parity name-only IDs (`tool_version` is an attribute,
   not an ID input).

## Synthetic scenario suite (13 scenarios)

| Scenario ID | Coverage |
| --- | --- |
| `phishing_email_full` | Email headers with subject, RFC 2606 sender, and `.docm` attachment |
| `phishing_email_inline_fr` | French inline phishing email description with `.zip` attachment |
| `email_subject_sender_no_attachment` | Subject and sender only; verifies no fabricated attachment |
| `email_negated_hypothetical` | Negated/simulated email suppressed (`emitted=False`) |
| `cert_thumbprint_adjacent_file_hash` | Adjacent SHA-256 cert thumbprint and file SHA-256 without swap |
| `cert_thumbprint_sha1_colon_and_file_sha1` | Colon-separated SHA-1 cert thumbprint next to file SHA-1 |
| `cert_serial_and_subject_only` | Serial number and subject DN without thumbprint |
| `software_version_pair` | `"version X of Y"` and `"Y vX"` product/version phrasing |
| `software_cve_explicit_link` | Explicit same-clause CVE link without cross-sentence leakage |
| `software_negated_cve_no_link` | Negated CVE claim leaves `linked_cve=None` |
| `tool_explicit_vs_versionless` | Explicit tool version extracted; version-less tools untouched |
| `excluded_974_artifacts` | All 6 `#974` artifact classes recorded as excluded, 0 emitted |
| `mixed_report_stix_stability` | Combined report verifying STIX 2.1 ID stability |

## Measured offline baseline

Run at commit base `a4b98d96743274d27f2b71bbbf56266942cdd4a8` with seed `1379`:

| Type | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `email-message` | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `x509-certificate` | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `software` | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `tool-version` | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

- Certificate-thumbprint-as-file-hash leakage: `0`
- Out-of-scope `#974` artifacts emitted: `0`
- Non-RFC-2606 emitted emails: `0`
- Email-attachment link accuracy: `4/4` (`1.0000`)
- Software-CVE link accuracy: `5/5` (`1.0000`)
- Combined link accuracy: `9/9` (`1.0000`)
- STIX 2.1 ID stability: `True` (`15` objects, `15` unique IDs, `0` collisions)

> **Scope caveat:** These synthetic scores validate extractor contracts and
> separation invariants only. They do **not** measure real-world precision or
> recall on AnnoCTR or in-house CTI reports, which are not yet annotated for
> these SCO types.

## Running the CLI

```bash
python scripts/eval_sco_extended_objects.py
python scripts/eval_sco_extended_objects.py --type x509-certificate
python scripts/eval_sco_extended_objects.py --json
python scripts/eval_sco_extended_objects.py --json-out /tmp/eval_1379.json --markdown-out /tmp/eval_1379.md
python scripts/eval_sco_extended_objects.py --input path/to/replay.json --seed 1379
```

Invalid `--input` files (missing file, malformed JSON, invalid schema, or
oversize payload) exit with code `2`.
