# Lifecycle Webhooks Delivery, Egress Policy, and Consumer Deduplication (#684)

This note documents the pure standard-library webhook delivery primitives added
in `pipeline/webhook_delivery.py` and the standalone verification helper in
`scripts/verify_webhook_signature.py`. They formalize outbound job lifecycle
notifications in line with CTIParsor's redirect and security guarantees
([security.md](../security.md)) and its 1.0 contract scope
([support-policy.md](../support-policy.md)).

## Delivery semantics and consumer deduplication

Lifecycle webhooks use **at-least-once** delivery. Transient network errors,
timeouts, HTTP `429`, and HTTP `5xx` responses may cause an event to be sent
more than once, and independent retries can arrive out of order relative to
subsequent job transitions.

Consumers should:

1. Verify the signature and timestamp window before parsing or acting on the body.
2. Deduplicate using the `X-CTIParsor-Event-Id` header (or `event_id` field)
   with an idempotency window. `ConsumerEventDeduplicator` provides a
   thread-safe, bounded FIFO set (`mark_if_new(event_id)`) for this purpose.
3. Treat job state transitions monotonically when handling out-of-order
   deliveries (for example, do not overwrite a finalized state with an earlier
   `job.started` notification).

## Administered destinations and egress/SSRF policy

`WebhookDestination` models an administered endpoint (`destination_id`, `url`,
`enabled`, `allowed_events`, `key_id`, `previous_key_id`, `timeout_seconds`,
`allow_http_local`). It never stores raw HMAC signing bytes.

Before any outbound transport call runs, `validate_destination_url` enforces:

- **HTTPS by default.** Plain `http://` is rejected unless
  `allow_http_local=True` **and** the host appears in `explicit_allowlist`.
- **No embedded credentials.** URLs carrying `user:pass@` components are blocked.
- **No local, private, link-local, or special targets.** `localhost`, `.local`,
  `.internal`, `.localhost`, loopback (`127.0.0.0/8`, `::1`), RFC 1918 private
  ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local and cloud
  metadata ranges (`169.254.0.0/16`, `fe80::/10`), multicast, reserved, and
  unspecified addresses (`0.0.0.0`, `::`) are denied unless explicitly listed in
  `explicit_allowlist`.
- **DNS resolution checking.** When `resolver_fn` is provided, every resolved
  IP address is checked against the same forbidden ranges to block private DNS
  and DNS rebinding targets.
- **No redirect following.** Consistent with [security.md](../security.md),
  HTTP redirect responses (`301`, `302`, `303`, `307`, `308`) are never followed.
  They are recorded with outcome `redirect_blocked` and moved immediately to the
  dead-letter queue.

## Minimal payload contract

`WebhookEvent` uses schema version `ctiparsor-webhook-event/1` and carries only
lifecycle metadata:

- Required: `schema_version`, `event_id`, `event_type`, `job_id`, `occurred_at`,
  `status`.
- Optional: `tlp`, `report_sha256`.

Allowed event types are `job.queued`, `job.started`, `job.completed`,
`job.failed`, `job.finalized`, and `job.cancelled`. `validate_minimal_payload`
rejects unexpected keys and explicitly blocks sensitive report fields such as
`text`, `content`, `report_text`, `bundle`, `entities`, `relationships`, and
`excerpt`. CTI report content is never emitted in webhook payloads.

## HMAC-SHA256 signing, key rotation, and replay protection

Every outbound attempt includes:

- `X-CTIParsor-Event-Id`: unique event identifier.
- `X-CTIParsor-Timestamp`: Unix epoch seconds when the attempt was signed.
- `X-CTIParsor-Key-Id`: active signing key identifier.
- `X-CTIParsor-Signature`: `v1=<hex-digest>` computed over
  `"{timestamp}.{event_id}.".encode("utf-8") + body_bytes`.

`verify_webhook_signature` checks:

1. `key_id` is present in the consumer's `keyring` (allowing both the active
   key and `previous_key_id` during rotation).
2. `abs(now_epoch - timestamp) <= replay_window_seconds` (default `300` seconds;
   otherwise fails with `replay_window_exceeded`).
3. Constant-time comparison via `hmac.compare_digest` (otherwise fails with
   `signature_mismatch`).

## Non-blocking outbox, retries, backoff, and dead-letter queue

`WebhookDispatcher.enqueue_event` validates the minimal payload and appends the
event to the in-memory outbox queue without performing any network or transport
call. Callers can therefore enqueue events cleanly outside blocking database
transactions.

`WebhookDispatcher.deliver_one` handles a single event/destination pair:

- Disabled destinations return `skipped_disabled`.
- Disallowed event types return `skipped_event_filter`.
- Blocked URLs return `blocked` with a single `blocked_egress` attempt.
- `2xx` returns `delivered`.
- `3xx` redirects record `redirect_blocked` and dead-letter immediately.
- `429` retries using a numeric `Retry-After` header capped by
  `max_backoff_seconds`.
- `5xx`, `TimeoutError`, `OSError`, and a malformed HTTP answer retry with exponential backoff:
  `min(base_delay_seconds * 2 ** (attempt_number - 1), max_backoff_seconds)`.
- Other `4xx` responses record `permanent_error` and dead-letter immediately
  without wasting retries. So does a request the HTTP client itself refuses
  (`invalid_request`).
- Exhausted retries and permanent/redirect failures are appended to
  `dispatcher.dead_letters` as `DeadLetterEntry` records.

## Verification CLI

Consumers can validate captured webhook deliveries with
`scripts/verify_webhook_signature.py`:

```bash
python scripts/verify_webhook_signature.py \
  --payload event.json \
  --signature v1=<digest> \
  --timestamp 1766590000 \
  --event-id evt-123 \
  --key-id primary \
  --key-env WEBHOOK_SIGNING_MATERIAL \
  --replay-window 300 \
  --json
```

The command reads signing material solely from the environment variable named by
`--key-env`, never prints that value, exits `0` when valid, and exits `1` when
invalid, replayed, or misconfigured.

## Scope limits

This change delivers reusable standard-library primitives, CLI verification,
tests, and documentation only:

- It does **not** add a database migration or change the PostgreSQL schema.
- It does **not** modify `api/worker.py`, HTTP routes, or OpenAPI contracts.
- It does **not** change existing stable surfaces described in
  [support-policy.md](../support-policy.md).
