# Read-only TAXII 2.1 conformance study (#701)

## Purpose and scope

This study evaluates a strictly read-only TAXII 2.1 feed interface for CTIParsor and compares two deployment options:

1. **External TAXII 2.1 server + existing push client (`#1023`, ADR-0137)**: CTIParsor exports validated STIX 2.1 bundles via `api/taxii_client.py` (`POST /api/jobs/{job_id}/push/taxii`) to a dedicated TAXII server that owns subscriber authentication, persistence, retention, and distribution.
2. **Embedded read-only TAXII 2.1 MVP**: CTIParsor serves a read-only subset of TAXII 2.1 directly to subscribers.

To ground the comparison in runnable evidence rather than prose alone, `pipeline/taxii_readonly.py` implements a standalone, pure-stdlib, in-memory read-only TAXII 2.1 conformance prototype, and `scripts/check_taxii_conformance.py` verifies both the prototype's protocol guarantees and parser interoperability with `api.taxii_client.parse_taxii_discovery` and `api.taxii_client.parse_taxii_collections`.

No FastAPI routes, API contracts, database tables, or push-client behavior were modified by `#701`. The existing push capability (`#677` / `#1023`) remains documented in [api.md](../api.md), operational monitoring in [operations.md](../operations.md), and the 1.0 product boundary in [support-policy.md](../support-policy.md).

## Supported read-only TAXII 2.1 subset

All routes require trailing slashes and return `Content-Type: application/taxii+json;version=2.1` (including error responses):

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/taxii2/` | Discovery resource (`title`, `description`, `default`, `api_roots`). Interoperates with `api.taxii_client.parse_taxii_discovery`. |
| `GET` | `/taxii2/<root>/` | API root metadata (`title`, `description`, `versions`, `max_content_length`). |
| `GET` | `/taxii2/<root>/collections/` | Lists only collections the authenticated principal may read (`can_write: false`). Interoperates with `api.taxii_client.parse_taxii_collections`. |
| `GET` | `/taxii2/<root>/collections/<cid>/` | Single collection metadata (`can_read: true`, `can_write: false`). |
| `GET` | `/taxii2/<root>/collections/<cid>/objects/` | Paginated STIX 2.1 object envelope (`objects`, `more`, optional `next`) with filtering and version selection. |
| `GET` | `/taxii2/<root>/collections/<cid>/manifest/` | Paginated manifest envelope (`id`, `date_added`, `version`, `media_type`, `revoked`, `x_ctiparsor_tombstone`). |

## Unsupported operations

This prototype is intentionally read-only and distinct from the outbound push client (`#1023`):

- No inbound write API (`POST`, `PUT`, `PATCH`, `DELETE` return `405 Method Not Allowed` with `Allow: GET`).
- No `status` resource (`GET /taxii2/<root>/collections/<cid>/status/<id>/` returns `404`).
- No single-object delete endpoint or `DELETE .../objects/<id>/`.
- No live HTTP/TLS socket server, database persistence, or FastAPI mounting.
- No multi-tenant team isolation beyond per-principal `allowed_collections` checks in the prototype model.

## Protocol, security, and quota semantics

### Authentication and authorization

- Principals store only lowercase 64-character SHA-256 hex digests (`TaxiiPrincipal.token_sha256`); plaintext credentials are never stored or echoed in responses.
- Bearer tokens are verified in constant time with `hmac.compare_digest` across all principals after SHA-256 hashing.
- Missing, malformed, non-Bearer, or unknown credentials return `401 Unauthorized` with `WWW-Authenticate: Bearer`.
- Unknown API roots and unknown collections return `404 Not Found`. Access to an existing collection outside `principal.allowed_collections` returns `403 Forbidden`.
- Collection listings (`/collections/`) return only collections authorized for the authenticated principal.

### Media-type negotiation and read-only enforcement

- Non-`GET` methods return `405 Method Not Allowed` with `Allow: GET`.
- The `Accept` header is validated strictly:
  - Allowed: omitted `Accept`, `*/*`, `application/taxii+json`, and `application/taxii+json;version=2.1` (when `q > 0`).
  - Rejected with `406 Not Acceptable`: unsupported MIME types (for example `application/json`, `application/stix+json;version=2.1`), TAXII versions other than `2.1`, or `q=0`.
- Every response (success or error) carries `Content-Type: application/taxii+json;version=2.1`.

### Pagination and filtering

- Responses are sorted deterministically by `(date_added, object_id, version)` ascending in UTC.
- `limit` must be a positive integer and is clamped to `quota.max_page_size`; invalid values return `400 Bad Request`.
- When additional items remain, envelopes return `"more": true` and an opaque base64url `next` cursor bound to a SHA-256 fingerprint of the active filter set. Reusing a cursor with modified filters returns `400 Bad Request`.
- Non-empty `/objects/` and `/manifest/` responses include `X-TAXII-Date-Added-First` and `X-TAXII-Date-Added-Last`. Empty pages omit both headers.
- `added_after` requires a timezone-aware ISO-8601 timestamp (`Z` or explicit offset) and applies a strict greater-than (`>`) comparison against `date_added`.
- `match[id]` and `match[type]` accept comma-separated or repeated values.
- `match[version]` defaults to `last` and supports `last`, `first`, `all`, or exact timezone-aware ISO-8601 timestamps.

### Modified objects and explicit tombstones

- Multiple versions of the same STIX object ID are retained as separate `TaxiiStoredObject` entries with distinct `version` and `date_added` timestamps.
- Revoked objects carry `"revoked": true` in both `/objects/` and `/manifest/`.
- Deletions/retractions are modeled explicitly as tombstone entries (`is_tombstone=True`), serialized with `"revoked": true` and `"x_ctiparsor_tombstone": true` so incremental `added_after` consumers observe retractions without losing history.

### Bounded quotas

- `max_page_size`: upper bound on requested `limit`.
- `max_response_bytes`: deterministic two-stage enforcement:
  1. If a candidate page envelope exceeds `max_response_bytes` and holds more than one item, the page size is shrunk until it fits, setting `"more": true` and issuing a `next` cursor for the remaining items.
  2. If even a single item exceeds `max_response_bytes`, the server returns `413 Payload Too Large`.
- `max_requests_per_window` / `window_seconds`: per-principal sliding-window rate limit returning `429 Too Many Requests` with a positive integer `Retry-After` header.

## Observed conformance check output

Command run on 2026-12-25 from worktree `CTIParsor-wt/701`:

```text
~/.cache/ctiparsor-ci312/bin/python scripts/check_taxii_conformance.py
```

Observed result (exit code `0`): **20/20 passed**.

| Case ID | Passed | Expected | Actual |
|---|---|---|---|
| `discovery-metadata` | PASS | 200 with title, default, api_roots, TAXII 2.1 Content-Type | status=200, ct=application/taxii+json;version=2.1, roots=['https://taxii.example.invalid/taxii2/api1/'] |
| `api-root-metadata` | PASS | 200 with versions containing TAXII 2.1 and int max_content_length | status=200, versions=['application/taxii+json;version=2.1'] |
| `collections-listing` | PASS | 200 with ['col-public'] and can_write=False | status=200, ids=['col-public'] |
| `collection-single` | PASS | 200 with id=col-public, can_read=True, can_write=False | status=200, id=col-public, can_write=False |
| `auth-missing-token` | PASS | 401 with WWW-Authenticate: Bearer | status=401, www_auth=Bearer |
| `auth-invalid-token` | PASS | 401 with WWW-Authenticate: Bearer and no echoed credential | status=401, echoed=False |
| `authz-denied-collection` | PASS | 403 without echoed credential | status=403, echoed=False |
| `unknown-root-404` | PASS | 404 | status=404 |
| `unknown-collection-404` | PASS | 404 | status=404 |
| `readonly-method-405` | PASS | all 405 with Allow: GET | statuses={'POST': 405, 'PUT': 405, 'PATCH': 405, 'DELETE': 405}, allows={'POST': 'GET', 'PUT': 'GET', 'PATCH': 'GET', 'DELETE': 'GET'} |
| `accept-negotiation-406` | PASS | 406 for bad MIME/version, 200 for */*, base TAXII, TAXII 2.1 | bad_mime=406, bad_ver=406, allowed=[200, 200, 200] |
| `pagination-stable` | PASS | 2 pages of 2 items with accurate more/next and date-added headers | p1_count=2, p1_more=True, p2_count=2 |
| `filter-added-after-strict` | PASS | only objects added strictly after 2026-12-03T08:01:00.000Z | ids=['indicator--33333333-3333-4333-8333-333333333333'] |
| `filter-match-id-and-type` | PASS | 1 malware for match[id], 2 latest indicators for match[type] | by_id=1, by_type=2 |
| `filter-match-version` | PASS | last=2026-12-02, first=2026-12-01, all=2, exact=2026-12-01 | all_count=2, last=['2026-12-02T12:00:00.000Z'] |
| `modified-and-tombstone` | PASS | 4 manifest entries, 2 revoked, 1 explicit tombstone | entries=4, revoked=2, tombstones=1 |
| `quota-rate-limit-429` | PASS | 200, 200, then 429 with Retry-After > 0 | statuses=[200, 200, 429], retry_after='30' |
| `quota-response-bytes` | PASS | 200 shrunk page <= 450 bytes with more=True, and 413 when single item > 120 bytes | shrunk_status=200, shrunk_len=386, tiny_status=413 |
| `interop-parse-discovery` | PASS | valid TaxiiDiscovery with default in api_roots | title='CTIParsor Read-Only TAXII 2.1 Study Server', default='https://taxii.example.invalid/taxii2/api1/', roots=1 |
| `interop-parse-collections` | PASS | 2 read-only TaxiiCollection entries (col-public, col-restricted) | ids=['col-public', 'col-restricted'], can_write=[False, False] |

## External server vs embedded read-only MVP decision matrix

Computed by `assess_taxii_deployment_option()` with CTIParsor's current defaults:

- **Recommended option**: `external_server_with_push_client`
- **External server + push client score**: `9`
- **Embedded read-only MVP score**: `2`

| Criterion | External server + push client (`#1023`) | Embedded read-only MVP |
|---|---|---|
| Existing outbound support | Already shipped in `api/taxii_client.py` (`+3`) | Not needed only if push is absent (`0`) |
| Subscriber lifecycle and ACLs | Decoupled from CTIParsor (`+2`) | Adds collection-level authz surface to CTIParsor (`0`) |
| Single-maintainer cost | Avoids long-term TAXII server protocol maintenance (`+2`) | Requires maintaining pagination, negotiation, quotas, and versioning (`0`) |
| Persistent version history and tombstones | Handled natively by dedicated TAXII storage (`+2`) | Requires new DB schema and retention logic (`0`) |
| Multi-tenant feeds | Supported externally without changing 1.0 scope | Conflicts with shared-team 1.0 boundary (`+1` only when single-team) |
| External subscriber exposure | Edge hardening and rate limits live on TAXII host | Expands CTIParsor attack surface (`+1` only when internal-only) |
| Inbound write API | Supported externally when needed | Explicitly out of scope for read-only MVP |

## Recommendation

Keep **external TAXII 2.1 server + existing push client (`#1023`)** as CTIParsor's production architecture. Revisit an embedded read-only endpoint only if a deployment has no external TAXII server available, operates strictly inside one trusted team without persistent version-history requirements, and explicitly accepts owning the additional API, storage, and security surface.
