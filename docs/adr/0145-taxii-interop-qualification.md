# ADR-0145: qualifying the TAXII 2.1 push client against real servers (medallion, OpenCTI)

**Status:** Accepted (2026-12-27, the maintainer's choice, #1044, after the run was repeated the same day; the push stays experimental until a run on a release candidate)
**Date:** 2026-12-22
**Deciders:** maintainer
**Relates to:** [ADR-0137](0137-taxii-21-push-client.md) (the TAXII 2.1 push client this
qualifies), [ADR-0097](0097-1-0-is-a-shared-service-for-one-team.md) (egress policy),
[ADR-0066](0066-stix-ids-are-opencti-standard-ids.md) (deterministic STIX ids),
[ADR-0084](0084-a-bundle-stage-5-refuses-is-not-served.md) (only a validated bundle
leaves), issue #937 (digest-pinned test stack), issue #701 (TAXII server / pull /
channels, still out of scope).

## Context

ADR-0137 delivered the push client (`api/taxii_client.py`) with unit, API, CLI and
ephemeral-TLS tests only; its own consequences section says live integration tests
against an OASIS `medallion` (`cti-taxii-server`) container and a running OpenCTI TAXII
2.1 endpoint had not been executed. Issue #1044 closes that gap: it adds the two
servers to the digest-pinned test stack (`docker/opencti-test/compose.yaml`), the
interop tests (`tests/test_issue_1044.py`), this ADR, and the dated row of the
interoperability matrix in `docs/support-policy.md`.

This ADR records what "interoperable" means for the push client, the limits it keeps,
and the live qualification plan with its first results.

## Decision

1. **Definition of the qualified behaviour.** A push is interoperable when, against
a real TAXII 2.1 server:
   - **Discovery** works end to end: `GET <base>/taxii2/`, then the `default` (or
     `api_roots[0]`) API root is used, and a discovered root on another origin is
     refused (override with `TAXII_API_ROOT`). Both test servers advertise
     absolute URLs on their own origin, which the client accepts.
   - **Collections** are listed and the target collection must exist with
     `can_write: true` before any POST.
   - **Push** `POST <api_root>/collections/<id>/objects/` with
     `Content-Type: application/taxii+json;version=2.1`, batched by `TAXII_BATCH_SIZE`,
     accepts HTTP 200/202 and a strictly parsed Status resource.
   - **Read-back** (`GET .../objects/`, new `TaxiiClient.get_objects`, paginated on
     `more`/`next`) returns the pushed objects: a re-push of an unchanged bundle sends
     byte-identical objects and the server stores no duplicate; a new `modified`
     version of the same id replaces the stored one instead of adding a second object.
   - **Status polling** (new `TaxiiClient.get_status`) follows an asynchronous push
     to `complete`.

2. **Egress security stays as ADR-0137 / ADR-0097 decided.** Nothing in this
   qualification relaxes the client: HTTPS only outside `TAXII_DEV_ALLOWLIST`
   (loopback-only, plain HTTP for tests), private RFC1918/ULA only over HTTPS via
   `TAXII_ALLOWED_HOSTS`, metadata/link-local/CGNAT/loopback never, DNS-pinned
   sockets, optional leaf SHA-256 pinning, fail-closed `TAXII_MAX_TLP` checked before
   any DNS lookup, credentials from a chmod-600 `O_NOFOLLOW` file, POST redirects
   refused. The interop tests deliberately exercise the dev allowlist on loopback
   (`http://localhost:5000` and `http://localhost:4000`), which is the only plain-HTTP
   path the client ever takes.

3. **Idempotence is the client's deterministic ids plus the server's versioning.**
   CTIParsor emits deterministic UUIDv5 STIX ids (ADR-0066), so re-pushing an unchanged
   bundle sends identical `(id, modified)` objects and a compliant server dedups or
   versions them; the client additionally exposes `idempotency_key` (SHA-256 of the
   canonical bundle bytes) for logs and traceability. No tombstones, no remote deletes.

4. **Limits (unchanged, restated for the qualification).** Push-only; no TAXII server
   side, no pull/polling/channels (#701). Only `bundle_validation == "validated"`
   bundles leave (ADR-0084). TLP fail-closed against `TAXII_MAX_TLP` (default GREEN) on
   both the job TLP and the bundle markings. `TAXII_MAX_BUNDLE_BYTES` (32 MiB) and
   `TAXII_MAX_RESPONSE_BYTES` (10 MiB) bound what is sent and parsed;
   `TAXII_BATCH_SIZE` (100) bounds each POST.

5. **Test stack and tests.** `docker/opencti-test/compose.yaml` gains a `medallion`
   service — the OASIS reference server `cti-taxii-server`, image
   `ocddev/cti-taxii-server:latest` pinned by digest
   (`sha256:d87ce4798631a2d94cc8b604b48889bb937ede245cfb151db84a0718f1843fc8`), run with
   an in-memory backend seeded from the image's own `default_data.json` (discovery
   `default` = `http://localhost:5000/trustgroup1/`, read+write collection
   `365fed99-08fa-fdcd-a1b3-fb247eb41d01`, basic auth `admin:Password0`), published on
   `127.0.0.1:5000` — the port the baked discovery advertises, so discovery stays
   same-origin. The OpenCTI services of #937 are untouched. `tests/test_issue_1044.py`
   holds the unit tests (discovery, idempotence, allowlist refusals, read-back parsers)
   and the two integration tests; each integration test skips cleanly when docker, the
   image, the port or the OpenCTI token is unavailable, and never touches a stack it
   did not start.

6. **Live qualification plan (and first results, 2026-12-22, this branch).**

   | Target | Version / digest | Procedure | Result (2026-12-22) |
   |---|---|---|---|
   | medallion (OASIS cti-taxii-server) | `ocddev/cti-taxii-server:latest` @ `sha256:d87ce479…843fc8` | push a 2-object TLP:GREEN bundle (identity + indicator) to collection `365fed99…`, read back with `get_objects`, compare; re-push identical; push a `modified` indicator | PASS — discovery `http://localhost:5000/trustgroup1`, push 202/200 with `failure_count=0`, read-back returns exactly the pushed objects, identical re-push adds no duplicate (same `idempotency_key`), `modified` version replaces the stored indicator (still one object per id) |
   | OpenCTI TAXII 2.1 endpoint | `opencti/platform:7.261215.0` @ `sha256:83ffb14f…51279` (compose of #937) | create an `IngestionTaxiiCollection` via GraphQL with `ingestion_running=true`, push the same kind of bundle with the admin token as bearer, poll `get_status` to `complete`, verify the indicator via GraphQL | PASS — discovery `http://localhost:4000/taxii2/root/`, push accepted (`pending`), status polls to `complete` with `success_count=2, failure_count=0` (bundle size), the indicator is found in OpenCTI by name; collection deleted afterwards |

   Limits found while qualifying: medallion (this 2021 build) reports an unchanged
   `(id, modified)` object re-sent in a mixed batch as a `failure_count` entry
   ("Unable to process object") while still storing no duplicate — the read-back,
   not the failure count, is the dedup evidence. OpenCTI only accepts pushes on an
   ingestion collection with `ingestion_running === true` (write-only: `can_read` is
   false there), so read-back against OpenCTI goes through GraphQL, not TAXII GET.

7. **Second run (2026-12-27, `main` at `cefd60fe`).** The two live tests had started to fail on the maintainer's
   machine. Both causes were in the test servers:

   - **medallion** answers HTTP 500 to a read that needs a second page (`KeyError: 'limit'` in its memory backend).
     The collection had grown past one page, because each test run adds objects to it. A restart empties it.
   - **OpenCTI** keeps a queue for each ingestion collection that was ever created, also after the collection is
     deleted. Its worker opens a connection per queue, and had reached its limit of 1,024 open files: the pushes
     were accepted and stayed `pending`. A restart was not enough. With the limit raised to 65,536, the worker
     emptied the queues.

   `tests/test_issue_1044.py` then passed twice in a row, 11 tests out of 11, against the medallion image of the table
   and OpenCTI 7.261215.0 (platform and worker). `docker/opencti-test/compose.yaml` now sets that limit for the worker.
   It names worker 7.261223.0 since then: this run did not test that version.

## Consequences

- The TAXII push row of `docs/support-policy.md` now carries a dated live-qualification
  result with the versions and digests above; the capability stays **experimental**
  until a run is repeated on a release candidate.
- Re-running the qualification is one pytest file: `tests/test_issue_1044.py` (the two
  integration tests run wherever docker and the compose stack are available, skip
  cleanly elsewhere — "non vérifié localement" then applies).
- The route `POST /api/jobs/{job_id}/push/taxii` (`api/routes/export.py`, claim of
  #1146 in the same wave) needed no change for the qualification: env-configured push
  plus the new read-back methods were enough.
- Reading back a collection of more than one page is not qualified: this medallion build cannot serve it, and
  OpenCTI does not allow a read. A push asks for its own objects by id.
- Out of scope, unchanged: TAXII server side, pull/polling, channels (#701); the push
  has no DB ledger (`export_destinations` is OpenCTI-only, ADR-0118).

## Alternatives considered

- **A third-party TAXII 2.1 server image other than medallion:** medallion is the OASIS
  TC reference implementation; the published `ocddev/cti-taxii-server` image is built
  from `oasis-open/cti-taxii-server` (Orange Cyberdefense fork) and is pinnable by
  digest, which a locally built image could not be in the compose file.
- **Asserting dedup through the push status only:** rejected — a server may report
  success without storing a duplicate; the read-back comparison is the actual
  interop evidence.
- **Reading OpenCTI back over TAXII GET:** impossible on ingestion collections
  (`can_read: false` by design), so the OpenCTI test verifies through GraphQL.
