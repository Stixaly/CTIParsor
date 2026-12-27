# ADR-0157: The webhooks leave from a database queue

**Status:** Accepted (2026-12-27)

**Date:** 2026-12-27

**Deciders:** maintainer

**Relates to:** [ADR-0046](0046-worker-container.md) (the queue loop),
[ADR-0118](0118-export-a-validated-bundle-to-opencti.md) (the administered destinations),
[ADR-0053](0053-postgresql-only-sqlite-removed.md) (one database)

## Context

A SOAR or a ticketing tool that follows a report had to ask the API again and again. The first
module written for #684 kept its events in the memory of a process, and nothing called it.

## Decision

1. **A trigger on `jobs` writes the event**, one row per destination, in the transaction that
   changes the status. A dozen places change it, in the API and in the worker. None can forget
   the event, and a change that is rolled back leaves none. With no destination, no row is written.
2. **The queue loops deliver.** No new service. Each loop looks every five seconds, on a thread of
   its own: a slow receiver never holds a report. A row belongs to one loop for two minutes; after
   that another one sends it again.
3. **At least once, in no promised order.** The event id stays the same at each attempt, and the
   receiver drops what it has seen. An exactly-once delivery over HTTP does not exist.
4. **The body holds ids, a status and a time.** No title, no TLP, no text. The receiver reads the
   rest with its own token, under its own rights.
5. **A signature over the time, the event id and the body** (HMAC-SHA256). The keys are in a file
   of the operator. The database holds only the id of a key.
6. **The address follows the rules of an OpenCTI destination**: HTTPS, public, checked again at each
   attempt, dialled at the address that was checked, no redirect. A receiver is often internal, so
   the operator can name hosts allowed on a private network. An administrator of the application
   cannot. A metadata address is always refused, and loopback too, except for a host of
   `OPENCTI_DEV_ALLOWLIST`, a setting for development.

## Consequences

- A status that is added to `jobs` has to be added to the trigger.
- Many reports sent at once give as many rows. Each loop sends them one after the other: a receiver
  that times out delays the others by 20 seconds at most for each delivery.
- A delivery has no metric. Its state is in the API.

## Rejected

- **A call from each place that changes the status:** the next one would forget it.
- **`LISTEN`/`NOTIFY` alone:** what is sent while nobody listens is lost.
- **The key in the database:** a copy of the database would sign.
