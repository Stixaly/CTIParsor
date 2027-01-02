# ADR-0118: Export a validated bundle to an administered OpenCTI destination, with a push ledger

**Status:** Accepted (2026-12-19; proposed 2026-12-12 — delivered on main: `api/routes/export.py`, `api/opencti_client.py`, `export_jobs`. The dated amendment of #1187 (the push requires `validated` exactly, not only `invalid` refused) lives on the open PR branch `fix/1187-export-requires-validated`, not yet merged on main)
**Date:** 2026-12-12
**Deciders:** maintainer
**Relates to:** ADR-0084 (only a validated bundle leaves), ADR-0097 (roles, network
posture, audit), ADR-0077 (versioned migrations), ADR-0094 item 1 (the contract),
ADR-0090 check A4 (the throwaway OpenCTI of `docker/opencti-test`), issue #677.
TAXII is issue #1023 and is explicitly out of this MVP.

## Context

Issue #677 asks for an explicit, audited way to push a report's bundle to an
OpenCTI platform. Before this change the only paths were manual scripts
(`scripts/opencti_import_bundle.py`, pycti-based, token from a file) against the
throwaway test instance; nothing in `api/` made a network call except the OIDC
client. The bundle of record is `jobs.bundle_json` with Stage 5's verdict in
`jobs.bundle_validation` (ADR-0084: an `invalid` bundle never leaves).

The two risks that shape the decision:

1. **The destination URL is SSRF surface.** A URL typed per request would let an
   analyst (or a forged request) make the server dial loopback, a cloud metadata
   endpoint, an internal host. The same URL re-resolved at connect time is a DNS
   rebinding window.
2. **Secrets and the far end.** The OpenCTI API token must not live in an env var,
   git or logs; the answer of OpenCTI is untrusted data (size, JSON depth).

## Decision

1. **Destinations are administered, not typed per request.** An `admin` registers
   each OpenCTI in the `export_destinations` table (name, base URL, max TLP, max PAP) through
   `POST /api/export/destinations`; the export route takes the NAME only and answers
   400 to a URL. The URL is validated at registration and again at every export and
   every redirect hop.
2. **The push is one route, analyst role:** `POST /api/jobs/{job_id}/export/opencti`.
   409 when the job has no bundle or Stage 5 refused it (ADR-0084); fail-closed 409
   when the job's TLP is above the destination's `max_tlp`, or its PAP above `max_pap`; 503 when the token file
   is missing/unreadable/too open. The bundle is sent **as it stands** — hostile
   report content included; OpenCTI is the one that must escape what it renders.
3. **Network rules (api/opencti_client.py), enforced in code and tested:**
   - https only; plain http only for an explicit dev allowlist
     (`OPENCTI_DEV_ALLOWLIST`, host[:port] entries that must resolve to loopback
     only — `docker/opencti-test`'s 127.0.0.1:4000), never in production;
   - every address the host resolves to must be public (loopback, private,
     link-local, reserved, multicast, unspecified, RFC 6598 shared space refused;
     IPv4-mapped IPv6 unwrapped); blocked names (`localhost`, `*.internal`, cloud
     metadata names) refused before DNS;
   - the connection dials one of the **verified** addresses while the original
     hostname keeps the Host header, TLS SNI and the certificate check — the client
     uses httpx on a transport whose socket is pinned, no proxy (a proxy would
     re-resolve the name itself);
   - redirects are followed by hand (never automatically): each hop is re-validated
     (DNS re-resolved, all addresses re-checked) and `Authorization`, `Cookie` and
     `Proxy-Authorization` are dropped on a cross-origin hop;
   - the answer is read while streaming under a hard byte cap
     (`OPENCTI_MAX_RESPONSE_BYTES`, 10 Mo, never trusting Content-Length) and parsed
     as JSON with a depth bound and no NaN/Infinity. It is never executed, never
     logged whole.
4. **The token comes from a file:** `OPENCTI_TOKEN_FILE`, a regular file with no
   group/other permission bits (chmod 600), read at each export, never logged, never
   in an env var or git. Under Docker it is mounted read-only like
   `/run/secrets/db_password` (`compose.yaml`).
5. **The push is a ledger, never silent.** `export_jobs` (migration 24) holds one
   row per (job, destination, bundle): status, attempts (at most
   `OPENCTI_MAX_ATTEMPTS` = 3, with backoff), the idempotency key (sha256 of the
   exact bundle bytes), the bounded result JSON, the error. A second export of the
   same bundle to the same destination answers the delivered record without pushing
   again (OpenCTI dedupes by STIX id anyway — verified against the real instance).
   A row a dead process left `pending`/`sending` is marked `failed` ("interrupted")
   by the next export call. A final failure is a 502 whose body is the ledger row.
   `GET /api/jobs/{job_id}/export` reads the ledger (reader). The route is a
   `POST /api/...`, so the audit middleware (ADR-0097 item 17) records it; it never
   records a body, cookie or token.
6. **The push is a per-object GraphQL import** — the way the OpenCTI worker (and
   pycti, and `scripts/opencti_import_check.py` against `docker/opencti-test`)
   imports a bundle: one typed mutation per object (`stixDomainObjectAdd`,
   `stixCyberObservableAdd`, `stixCoreRelationshipAdd`, `markingDefinitionAdd`,
   `labelAdd`, `externalReferenceAdd`) against `<base>/graphql`, bearer token,
   upserting by STIX id. The TLP and PAP markings of the platform are not re-sent
   (it ships them under the same well-known ids); another marking that states only
   a level is sent as the platform's own definition, a marking that says more is
   refused, and an object carrying a refused marking is refused too, unless the
   destination already holds that marking
   (#1873). Per-object refusals are collected
   into the partial result, never dropped silently; a transport failure fails the
   attempt and the whole push is retried — idempotent, since every object upserts
   by id, so a second push of the same bundle adds no duplicate. The bundle's
   content is sent as it stands; OpenCTI is the one that escapes what it renders.

## Consequences

- The export is synchronous in the API request (up to 3 attempts x the timeout);
  it is rate-limited (10/minute) and meant for an analyst's explicit action, not a
  bulk path. A background worker is a later lot if volume demands it.
- Compose: the app reaches an export destination through the `frontend` network
  (the only egress network); `backend` stays internal. In dev against
  `docker/opencti-test`, run the API on the host with `OPENCTI_DEV_ALLOWLIST=127.0.0.1`.
- `scripts/opencti_*.py` stay the manual/offline tools; the in-app export is the
  route above.
- The contract grows: the new operations in `contract/openapi.json`, the new
  `OPENCTI_*` variables in `contract/config.json` (regenerated with
  `python scripts/contract.py write`).

## Alternatives considered

- **Destination from env only** (`OPENCTI_URL`): one destination, no per-destination
  TLP ceiling, and the URL would still need the same SSRF checks — the table costs
  little and is what "administered" means.
- **`stixBundlePush`** (connector mutation): needs a registered non-built-in
  connector id and a connector JWT, not an API token — and the minimal
  `docker/opencti-test` stack registers no such connector.
- **File upload (`uploadImport` / `uploadAndAskJobImport`)**: the platform's UI
  import path, but it routes by mimetype to INTERNAL_IMPORT_FILE connectors, and
  the test stack only registers the CSV mapper — a STIX file is stored but never
  imported, and on full deployments it lands in a draft awaiting validation.
  Per-object import is the only API-token path that lands objects directly, and it
  is what the project's own A4 check uses.
- **Letting httpx follow redirects**: it would re-resolve DNS per hop without the
  per-hop re-validation and header stripping the policy requires.

## Amendment (2026-12-19, #1187): the push requires the verdict `validated`, like the preview

Issue #1187 found that decision 2's 409 covered only an `invalid` bundle: a
bundle whose Stage 5 verdict was `unverified` (the STIX 2.1 schemas were
missing) or `unknown` (built before the verdict was stored) was pushed to the
destination, while the preview (#1142, ADR-0136) and the UI both required
`validated`. Decision: **the push now requires `validated` exactly like the
preview** — any other verdict is refused with 409 before any network call and
before any `export_jobs` row is written, and `detail` carries the verdict
(`{"validation": "invalid", "errors": [...]}` for a refused bundle,
`{"validation": "unverified"|"unknown", "detail": "a validated STIX bundle is
required"}` otherwise). The route already answered 409 in those cases, so
`contract/openapi.json` needed no change.
