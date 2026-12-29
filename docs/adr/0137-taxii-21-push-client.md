# ADR-0137: TAXII 2.1 push client

**Status:** Accepted (2026-12-19; proposed 2026-12-18 — delivered on main: `api/taxii_client.py`, `POST /api/jobs/{job_id}/push/taxii`, `main.py --push-taxii`, `tests/test_taxii_client.py`, `tests/test_taxii_api_and_cli.py`)
**Date:** 2026-12-18
**Deciders:** maintainer
**Relates to:** [ADR-0066](0066-stix-ids-are-opencti-standard-ids.md) (deterministic STIX IDs), [ADR-0084](0084-a-bundle-stage-5-refuses-is-not-served.md) (only a validated bundle leaves), [ADR-0090](0090-enriching-an-existing-stix-bundle.md) (enriching an existing STIX bundle), [ADR-0097](0097-1-0-is-a-shared-service-for-one-team.md) (roles, audit, network posture), [ADR-0118](0118-export-a-validated-bundle-to-opencti.md) (OpenCTI export and pinned-socket SSRF transport), issue #1023, issue #701 (TAXII 2.1 server/pull/channels, out of scope).

## Context

Issue #1023 adds a TAXII 2.1 push path so analysts and CLI workflows can push a
validated STIX 2.1 bundle to an environment-configured TAXII 2.1 collection.
[ADR-0118](0118-export-a-validated-bundle-to-opencti.md) covers administered
OpenCTI GraphQL exports (`export_destinations` / `export_jobs`), while full
TAXII 2.1 server hosting, pull/polling, and channels belong to issue #701.

Four requirements shape the design:

1. **No new external TAXII library.** `cabby` supports TAXII 1.x (XML/HTTP)
   only, and third-party TAXII 2.1 libraries (such as `taxii2-client` over
   `requests`) do not provide CTIParsor's DNS-pinned socket transport, leaf
   certificate SHA-256 pinning, bounded streaming JSON parsing, or `O_NOFOLLOW`
   `chmod 600` credential validation.
2. **Environment-only configuration.** The target TAXII 2.1 server, collection,
   authentication mode, TLP ceiling, and TLS pinning are configured strictly by
   administrators through environment variables (`TAXII_*`), never supplied per
   request and without modifying `export_destinations` or `export_jobs`.
3. **Fail-closed egress and SSRF defence.** Both the job's TLP and STIX bundle
   markings must be checked before any DNS lookup or network call; destination
   URLs (server base, discovered API roots, and manual redirect hops) must be
   DNS-pinned and protected against SSRF and TLS downgrade/MITM.
4. **Strict validation gate.** Only bundles with `bundle_validation == "validated"`
   may be pushed (ADR-0084); `invalid` and `unverified` bundles are refused.

## Decision

1. **In-house TAXII 2.1 push client (`api/taxii_client.py`), reusing the
   pinned-socket transport of `api/opencti_client.py`.**
   `TaxiiClient` is implemented directly on `httpx` + `http.client` via
   `_PinnedTransport`, `_PinnedHTTPSConnection`, `_resolve_all`,
   `_ip_is_public`, and `parse_json_bounded` from `api/opencti_client.py`. No
   external TAXII dependency is added to `requirements*.txt`.

2. **Environment-only configuration (no database schema change).**
   All settings come from `.env` / process environment (`TaxiiConfig.from_env()`):
   - `TAXII_SERVER_URL`: base URL of the TAXII 2.1 server.
   - `TAXII_COLLECTION_ID`: target collection ID, validated as a single safe
     path segment matching `^[A-Za-z0-9._-]{1,128}$` without `..` or `.`.
   - `TAXII_API_ROOT`: optional path or URL override; when unset, discovered
     from `/taxii2/`.
   - `TAXII_AUTH_TYPE`: `none` (default), `bearer`, or `basic` (any other value
     fails closed).
   - `TAXII_AUTH_FILE`: path to a regular `chmod 600` file opened with
     `O_RDONLY | O_NOFOLLOW` and checked via `fstat` (`mode & 0o077 == 0`,
     max 64 KiB), holding `<token>` (for `bearer`) or `<username>:<password>`
     (for `basic`) with printable-ASCII/control-character validation; never
     logged or included in exceptions.
   - `TAXII_MAX_TLP`: fail-closed TLP ceiling, default `GREEN`.
   - `TAXII_ALLOWED_HOSTS`: comma-separated `host[:port]` entries permitted to
     resolve to private RFC 1918 or IPv6 ULA addresses, over `https` only.
   - `TAXII_DEV_ALLOWLIST`: development/test-only comma-separated `host[:port]`
     entries permitted over plain `http` (must resolve to loopback only).
   - `TAXII_TLS_VERIFY`: boolean (default `true`); disabling logs a warning and
     is intended only alongside `TAXII_CERT_SHA256` for self-signed endpoints.
   - `TAXII_CERT_SHA256`: optional 64-hex-char SHA-256 leaf certificate
     fingerprint (colons allowed); requires `https` and refuses plain `http`
     targets or redirects.
   - `TAXII_TIMEOUT_S` (default `30.0`, connect capped at `10.0` s),
     `TAXII_MAX_ATTEMPTS` (default `3`), `TAXII_RETRY_BACKOFF_S` (default
     `2.0`, applied as `backoff * attempt`), `TAXII_MAX_REDIRECTS` (default `5`),
     `TAXII_BATCH_SIZE` (default `100`), `TAXII_MAX_RESPONSE_BYTES` (default
     `10485760` = 10 MiB), `TAXII_MAX_BUNDLE_BYTES` (default `33554432` = 32 MiB).

3. **TAXII 2.1 protocol, envelope, and batching.**
   - **Discovery:** unless `TAXII_API_ROOT` is set, `GET <base>/taxii2/` with
     `Accept: application/taxii+json;version=2.1`. The discovered `default` (or
     `api_roots[0]`) is validated by `check_taxii_url` and rejected if
     cross-origin with `TAXII_SERVER_URL` (override explicitly via
     `TAXII_API_ROOT`).
   - **Collection check:** `GET <api_root>/collections/` verifies that
     `TAXII_COLLECTION_ID` exists and has `can_write == true`.
   - **Push envelope & batching:** `POST <api_root>/collections/<id>/objects/`
     with `Content-Type: application/taxii+json;version=2.1`, payload
     `{"objects": chunk}` split into chunks of `TAXII_BATCH_SIZE` objects.
     Accepts HTTP `200` and `202` and strictly parses the TAXII 2.1 Status
     Resource (`id`, `status` in `complete` / `pending`, `total_count`,
     `success_count`, `failure_count`, `pending_count`). An empty `objects`
     list returns cleanly (`batches=0`, `objects_sent=0`, `status="complete"`)
     without issuing an empty `POST`.
   - **Bounded retries:** transient network errors, HTTP `429`, and `5xx` are
     retried up to `TAXII_MAX_ATTEMPTS` times; `4xx` client rejections fail
     immediately. For a `POST`, see the [amendment](#amendment-2026-12-26-a-batch-is-not-sent-again-blindly-1556).

4. **Idempotency, STIX versions/tombstones, and ADR-0090 `enrich` mode.**
   - **UUIDv5 deduplication:** CTIParsor emits deterministic UUIDv5 STIX 2.1
     identifiers ([ADR-0066](0066-stix-ids-are-opencti-standard-ids.md)).
     Re-pushing an unchanged bundle sends identical `(id, modified)` objects,
     which a compliant TAXII 2.1 server deduplicates or versions natively.
     CTIParsor does not generate STIX 2.1 `tombstone` objects or delete remote
     objects on re-push. The client computes `idempotency_key` (SHA-256 of the
     canonical bundle bytes) for traceability in `TaxiiPushResponse` and logs.
   - **Enrichment mode ([ADR-0090](0090-enriching-an-existing-stix-bundle.md)):**
     when a job ran in `enrich` mode, the push transmits the complete finalized
     bundle (baseline objects plus CTIParsor additions) so added relationships
     and references resolve against their target objects on the remote server.

5. **Security policy: validation gate, fail-closed TLP, SSRF pinning, TLS
   leaf pinning, and bounded parsing.**
   - **Strict validation gate:** requires `bundle_validation == "validated"`
     (ADR-0084); `invalid`, `unverified`, or missing bundles are refused (`409`
     on the API, non-zero failure on the CLI). Bundles larger than
     `TAXII_MAX_BUNDLE_BYTES` or failing `parse_json_bounded` are refused.
   - **Fail-closed TLP:** enforced before any DNS resolution or network call.
     Both `job["tlp_level"]` (falling back to `STIX_TLP` via `tlp_default()`)
     and STIX `object_marking_refs` / `granular_markings`
     (`extract_bundle_tlp`) are inspected; the more restrictive marking governs.
     Unrecognized TLP values, conflicting well-known `marking-definition`
     objects, unrecognized TLP-like markings, and dangling
     `marking-definition--` references fail closed (`TaxiiTlpError` / `409`).
   - **SSRF & redirect policy:** `https` only unless the host matches
     `TAXII_DEV_ALLOWLIST` (loopback only). RFC 1918 and IPv6 ULA addresses are
     allowed only over `https` when listed in `TAXII_ALLOWED_HOSTS`. Cloud
     metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`),
     link-local, CGNAT, site-local, `0.0.0.0/8`, 6to4/Teredo, multicast,
     reserved, and unspecified addresses are always refused. `trust_env=False`
     prevents proxy environment variables from bypassing DNS pinning. `POST`
     redirects are refused; `GET` redirects are followed manually up to
     `TAXII_MAX_REDIRECTS`, re-validated per hop, and strip `Authorization`,
     `Cookie`, and `Proxy-Authorization` on cross-origin hops.
   - **Leaf certificate SHA-256 pinning:** when `TAXII_CERT_SHA256` is set,
     `_PinnedHTTPSConnection.connect()` verifies the peer DER certificate
     SHA-256 via `hmac.compare_digest` immediately after the TLS handshake,
     before any HTTP request or credential leaves the host.
   - **Untrusted server responses:** streamed under `TAXII_MAX_RESPONSE_BYTES`
     and parsed by strict JSON parsers (`parse_taxii_discovery`,
     `parse_taxii_collections`, `parse_taxii_status`), fuzzed via
     `fuzz/fuzz_taxii_response.py` with five corpus seeds under
     `fuzz/corpus/taxii_response/`.

6. **Surfaces and access control.**
   - **REST API:** `POST /api/jobs/{job_id}/push/taxii` returns
     `TaxiiPushResponse`, requires role `analyst` (`api/auth/permissions.py`),
     is rate-limited to `10/minute`, and is logged in `audit_events` by the
     API audit middleware (ADR-0097).
   - **CLI:** `python main.py --push-taxii` pushes the validated bundle for
     single-file or `--input-dir` runs after Stage 5 passes with verdict
     `validated`.
   - **Contracts:** `contract/openapi.json`, `contract/cli.json`, and
     `contract/config.json` record the new route, CLI flag, and 17 variables.

## Out of scope

- **Issue #701 (TAXII 2.1 server, pull/polling client, channels):** CTIParsor
  does not expose TAXII 2.1 server endpoints, poll remote TAXII collections, or
  manage TAXII channels.
- **Database destination registry or push ledger for TAXII:** unlike OpenCTI
  exports (`export_destinations` / `export_jobs` in ADR-0118), TAXII 2.1 push
  uses environment configuration only and returns the aggregated status in the
  API/CLI response.

## Consequences

- Operators get an audited, fail-closed TAXII 2.1 push path across API and CLI
  with zero new third-party dependencies.
- Multi-destination TAXII routing or asynchronous background push retries would
  require adding persistence (analogous to `export_destinations` /
  `export_jobs`) in a future change.
- **Verification status:** unit, API, CLI, and ephemeral TLS server tests pass
  locally (`tests/test_taxii_client.py`, `tests/test_taxii_api_and_cli.py`), as
  do `ruff`, `scripts/contract.py check`, and the OpenCTI suites; live
  integration tests against an OASIS `medallion` (`cti-taxii-server`)
  container or a running OpenCTI TAXII 2.1 endpoint
  (`docker/opencti-test/compose.yaml`) have not yet been executed.

## Alternatives considered

- **`cabby`:** supports TAXII 1.x only; cannot speak TAXII 2.1 (`application/taxii+json;version=2.1`).
- **`taxii2-client`:** introduces a new external dependency over `requests`
  without pinned-socket SSRF protection, leaf cert SHA-256 pinning, bounded
  streaming response limits, or `O_NOFOLLOW` `chmod 600` credential loading.
- **Administered DB table (`export_destinations`):** would require schema
  migrations and UI changes to manage collection IDs, auth modes, and optional
  TLS fingerprints; environment variables keep #1023 minimal and explicit.

## Amendment (2026-12-26): a batch is not sent again blindly (#1556)

A batch whose answer was lost, or answered with a `5xx` other than `503`, may have
been stored. It was sent again at once, and also to the next address of the server.
A server that does not deduplicate then held its objects twice.

The client now asks the collection for the objects of the batch (`match[id]`,
`match[version]=all`) and sends only those it does not hold, by `id` and `modified`.
Objects already held count as successes. When the check itself fails (a collection
that cannot be read, or a server that ignores the filter), the push stops and says that the state of the
batch is unknown.

`429`, `503` and a connection that never opened are retried as before: the server did
not take the request. A server that answers `202` and stores later may not show the
objects yet; they are then sent again, and the deduplication of item 4 applies.

This covers one push. A push started again by the analyst sends every batch, and
relies on the deduplication of item 4.

An `Idempotency-Key` header was not chosen: TAXII 2.1 does not define one, so a server
may ignore it without a word.

## Amendment (2026-12-28): verification is not turned off alone

`TAXII_TLS_VERIFY=false` is now refused as a configuration error unless `TAXII_CERT_SHA256`
pins the certificate or `TAXII_ALLOW_INSECURE_TLS=1` is set. This replaces "disabling logs a
warning" in the decision above.
