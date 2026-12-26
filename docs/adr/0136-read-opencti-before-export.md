# ADR-0136: Read OpenCTI before export

**Status:** Accepted (2026-12-19 — delivered on main: the read-only preview in `api/routes/export.py` with the `new`/`joins`/`ambiguous`/`unverified` states, `tests/test_opencti_preview_issue_1142.py`)
**Date:** 2026-12-18
**Relates to:** [ADR-0066](0066-stix-ids-are-opencti-standard-ids.md), [ADR-0118](0118-export-a-validated-bundle-to-opencti.md), [ADR-0132](0132-object-aliases-come-from-attack-spellings-the-report-writes.md), issue #1142

## Context

OpenCTI can merge an incoming object's name into an existing object's alias.
The same name can also belong to multiple objects or types. A STIX standard
ID alone cannot tell an analyst which of these cases an export might encounter.

## Decision

Provide a read-only preview for a validated bundle and an administratively
configured destination. The analyst sees one result for each named bundle
object, tied to the bundle SHA-256, destination and observation time. The
preview neither changes the bundle nor copies aliases from OpenCTI.

Use the destination's existing `OPENCTI_TOKEN_FILE` credential. Its account
must have `KNOWLEDGE` and permission to read the relevant objects. Check
destination, validation, TLP and bundle limits before any request. Use
OpenCTI `eq` filters on names and aliases (that read folds case and accents, so "CAFE" finds "Café") and refuse redirects. A returned
node is attributed to the requested names by a comparison key: NFKD, the
Latin combining marks U+0300 to U+036F removed, then lowercased. What OpenCTI
folds beyond that (for example ß, æ, ø) matches no key, so the node's batch is
`unverified`.

Amended 2026-12-24 (#1142, measured on OpenCTI 7.261215.0,
[results](../eval/opencti-preview-1142.md)): the read and the import do not fold
alike. An import builds an object's id from its name lowercased and trimmed, so
it joins "ORCHID" to "Orchid" but creates "CAFE" beside "Café". The preview
said `joins` for the second. A returned object now counts only when its name or
an alias equals one of the bundle's once lowercased and trimmed. When accents
alone separate them, the state is `new` and `reason` says that OpenCTI holds the
name with other accents.

The destination address is verified once when the preview starts (`check_url`
at entry, every resolved address checked as public). All subsequent requests
dial one of those verified IPs directly (the socket is wrapped against the
original hostname for SNI and the certificate check): there is no re-resolution
and therefore no DNS rebinding during the preview. When an address accepts no
connection, the next one is tried within the same total time (#1557); a request
that was sent is never sent again.

At most one blocking operation per destination host runs at a time, and only
for the non-interruptible DNS resolution (`check_url` / `_resolve_all`).
HTTP requests (connection, send, read) do not take the per-host slot: they are
bounded by the deadline and the socket timeouts, and they share the global cap
of 4 outstanding blocking operations. If a DNS resolution for this host is
already in progress, the next preview is `unverified` immediately (fail-closed
for the DNS step).

Known limit: a DNS lookup cannot be interrupted. Up to 4 destinations whose DNS does not
answer can occupy the 4 global slots until the system resolver times out;
previews to them are `unverified`. Destinations are administered only.

Cover Threat Actor, Intrusion Set, Campaign, Malware and Tool. Sectors and
locations remain unverified because the export does not yet send them as
OpenCTI stores them. For threat actors, the same concrete type (group or
individual) as the push is required. The lookup examines other domain types
for collisions where the destination fields can be verified. The
[OpenCTI 7.261210.0 schema](https://github.com/OpenCTI-Platform/opencti/blob/7.261210.0/opencti-platform/opencti-graphql/config/schema/opencti.graphql#L14649-L14657)
defines the read-only, paginated `stixDomainObjects` query. The lookup
outcomes are:

| State | Meaning |
| --- | --- |
| `new` | Complete lookup succeeded and no object matched any bundle name or alias as an import compares them. |
| `joins` | All matches resolve to one OpenCTI object of the same type; return its ID and name. |
| `ambiguous` | Multiple objects match, or an object of a different type matches. |
| `unverified` | Unsupported type, incomplete reading, error, exhausted budget or invalid response. |

## Visibility

The preview shows every analyst the id and the primary name of the OpenCTI
objects the configured token can see, even if they are not in CTIParsor — that
is the point of the preview (to say "joins X"). The token is unique per
instance (`OPENCTI_TOKEN_FILE`); the administrator chooses a token whose
visibility suits all analysts of the instance (shared team space, ADR-0097).

## Consequences

The preview describes the destination as observed by the credential at the
time of the read. Asynchronous indexing, concurrent writes, invisible
objects and OpenCTI upsert rules can make the actual export differ. An
empty lookup is meaningful only after a complete, successful read.
