# Webhooks

CTIParsor can call an address when a report changes status. A SOAR or a ticketing tool then does
not have to ask the API again and again. Nothing is sent while no webhook is registered.

## Events

| Event | When |
|---|---|
| `job.queued` | the report waits for a worker, also when it goes back to the queue |
| `job.started` | a worker takes it |
| `job.for_review` | the extraction is over: an analyst can review it |
| `job.completed` | the report is finalized |
| `job.failed` | the extraction failed |
| `job.cancelled` | somebody cancelled it |

No event tells that an analyst has started to review a report (status `reviewing`).

```json
{"schema_version": "ctiparsor-webhook-event/1",
 "event_id": "1d0f6f0e-6d1c-4f5e-9a53-1f3a0f4c7e55",
 "event_type": "job.for_review",
 "job_id": "8c0e…",
 "status": "for_review",
 "occurred_at": "2026-12-27T10:15:02.120000+00:00"}
```

There is nothing else: no title, no marking, no text. Read the report with `GET /api/jobs/{job_id}`
and a token of your own.

## Register one

1. Write the signing keys in a file and set `WEBHOOK_KEYS_FILE` to its path:

   ```json
   {"soar-2026": "a random text of 32 characters or more"}
   ```

   `openssl rand -hex 32` makes one. Run `chmod 600` on the file. The API **and** the worker read
   it: with Compose, mount it in both services, for example with an override file:

   ```yaml
   services:
     app:
       volumes: ["./.secrets/webhook_keys:/run/secrets/webhook_keys:ro"]
     worker:
       volumes: ["./.secrets/webhook_keys:/run/secrets/webhook_keys:ro"]
   ```

2. If the receiver is on a private network, add its host to `WEBHOOK_PRIVATE_HOSTS`. It still needs
   HTTPS, with a certificate the application trusts. Restart the API and the worker.
3. As an administrator:

   ```
   POST /api/webhooks
   {"name": "soar", "url": "https://soar.example.org/hooks/cti", "key_id": "soar-2026",
    "events": ["job.for_review", "job.failed"]}
   ```

The address and the key are checked at once. The webhook hears what happens from then on.

## What the receiver does

Each request has four headers: `X-CTIParsor-Event-Id`, `X-CTIParsor-Timestamp` (Unix seconds),
`X-CTIParsor-Key-Id` and `X-CTIParsor-Signature`.

1. **Check the signature** before you read the body. It is `v1=` and the HMAC-SHA256, in
   hexadecimal, of `timestamp + "." + event id + "." + body`, with the bytes of the body as they
   arrived.
2. **Refuse an old request:** more than five minutes between the timestamp and your clock.
3. **Drop an event id you have already handled.** An event can arrive twice, for example when your
   answer was lost.
4. **Do not count on the order.** `occurred_at` gives it.
5. **Answer 2xx** within ten seconds, and do the work after.

An event id holds no `.`: refuse a request whose id has one.

`scripts/verify_webhook_signature.py` checks one request from a command line.

## When the receiver does not answer

| Answer | What happens |
|---|---|
| 2xx | delivered |
| none, 408, 425, 429, 5xx | sent again after 30 s, 2 min, 10 min, 1 h, 4 h, 8 h; a longer `Retry-After` is followed, up to 8 h |
| a redirect | never followed, and not sent again |
| another 4xx | not sent again |

A restart loses nothing: what waits is in the database. After the seventh attempt, or a refusal,
the delivery is `dead`. `GET /api/webhooks/{name}/deliveries?state=dead` lists them with the
reason, and `POST /api/webhooks/{name}/replay` sends them again. Deliveries that are over are kept
30 days.

## Change a key

1. Add the new key to the file, and to the receiver, next to the old one.
2. `PUT /api/webhooks/{name}/key` with `{"key_id": "soar-2027"}`. What waits is signed with it too.
3. Remove the old key from the receiver, then from the file.
