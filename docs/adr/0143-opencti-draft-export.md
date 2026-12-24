# ADR-0143: export OpenCTI to a draft workspace instead of the knowledge base

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1146, checked on OpenCTI 7.261215.0; off unless asked for)
**Date:** 2026-12-22
**Deciders:** maintainer
**Relates to:** [ADR-0118](0118-export-a-validated-bundle-to-opencti.md) (the export itself), [ADR-0136](0136-read-opencti-before-export.md) (the preview), issue #1146

## Context

The direct export (`POST /api/jobs/{id}/export/opencti`, ADR-0118) writes every
object of the validated bundle straight into the destination's knowledge base.
Relations are the least precise part of the bundle, and once in the base they are
shared with every consumer of the platform. OpenCTI (since **6.6.0**) offers draft
workspaces: a GraphQL request carrying the `opencti-draft-id` header is applied
inside that draft instead of the base, and nothing becomes visible in the base
until the draft is validated there.

Verified on the throwaway stack `docker/opencti-test` (platform `7.261215.0`,
2026-12-22), by hand with curl:

- `draftWorkspaces(first: 100, filters: <name eq>)` lists the drafts;
  `draftWorkspaceAdd(input: {name})` creates one and returns its id (a UUID);
- a mutation (`identityAdd`) sent **with** `opencti-draft-id: <draft>` answered an
  id, a base `stixCoreObjects` search (no header) returned 0 for the object's
  name, and the same search **with** the header returned it — the header scopes the
  mutation to the draft;
- re-sending the same mutation (same `stix_id`) with the header kept the draft's
  object count at 1 — upsert by STIX id inside the draft, no doublon;
- the UI page of a draft is `<base>/dashboard/drafts/<draft-id>`;
- GraphQL introspection is disabled on a production instance, so support cannot
  be probed with `__schema`: the version comes from `about { version }`.

Draft workspaces (and the header) were introduced in **OpenCTI 6.6.0** (release
notes; blog "Preview data ingestion with draft workspaces in OpenCTI 6.6").
Security note: before 7.260513.0 the platform did not check access to the draft
named by the header (BOLA, CVE-2026-121708) — the header is only ever sent to the
administered destination over the SSRF-pinned transport of
`api/opencti_client.py`, and dropped on a cross-origin redirect hop like a
credential.

## Decision

`POST /api/jobs/{id}/export/opencti` accepts `mode: "direct" | "draft"`
(default `"direct"`, backwards compatible).

- **`mode: "draft"`**: before any ledger row and any object mutation, CTIParsor
  resolves the draft on the destination: `about { version }` must be >= 6.6.0,
  then `draftWorkspaces` filtered by name; if no draft has that name,
  `draftWorkspaceAdd` creates it. **CTIParsor creates the draft**, named
  `ctiparsor-export-<first 16 hex chars of the sha256 of the exact bundle bytes>`
  — deterministic per bundle content. Every object mutation of the push then
  carries the `opencti-draft-id` header (`api/opencti_client.py`
  `push_bundle(bundle, draft_id=...)`).
- **Second send of the same bundle is idempotent at two levels**: the ledger
  (`export_jobs`, key = sha256 of the bundle) answers the delivered row without
  pushing again; and even through another destination row pointing at the same
  platform, the draft is found by name and reused — never a second draft. Inside
  the draft, OpenCTI upserts by STIX id, so a re-push adds no duplicate object.
- **A destination without draft workspaces is refused explicitly**: OpenCTI
  < 6.6.0 (or a build without the `draftWorkspace*` fields) answers the push
  with **409 `{"error": "draft_not_supported", ...}`** before any object mutation
  is sent — never a silent fallback to the base. The mode is never silently
  switched either: a bundle already delivered in the other mode to the same
  destination is a 409.
- **Tracking**: the delivered ledger row's `result.draft` keeps
  `{id, name, url, created}` — `<base>/dashboard/drafts/<id>` — so
  `GET /api/jobs/{id}/export` shows which draft holds the bundle; the UI
  (TopChrome) shows the mode chosen and the draft link of the last export.
- **Rights**: the same `OPENCTI_TOKEN_FILE` token as the direct push; the account
  must be allowed to create and use draft workspaces on the destination (the
  platform checks draft access since 7.260513.0). No new credential, no new
  secret.
- **Out of scope**: validating or deleting the draft stays in OpenCTI; CTIParsor
  never does it.

## Consequences

- A draft export changes nothing in the destination's base until someone
  validates the draft in OpenCTI — verified on the test stack (base search for the
  pushed report: 0; draft search with the header: the objects).
- The analyst sees in TopChrome whether the export goes to the base or to a
  draft, and gets the draft's link after the push.
- Destinations older than 6.6.0 keep working in `direct` mode; asking them for a draft
  is an explicit refusal, not an error after the fact.
- The draft name is derived from the bundle bytes, so two exports of the same
  bundle (any destination row of the same platform) share one draft; a new bundle
  version gets its own draft — both visible and named `ctiparsor-export-…` in
  OpenCTI.

## Alternatives considered

- **Workbench instead of draft**: workbenches are the predecessor and are
  deprecated in favour of drafts since 6.6 — not chosen.
- **Send to the base, delete on rejection**: the base is shared; a delete is not
  an undo (relations, notifications, downstream consumers already saw the objects) —
  rejected.
- **Buffer client-side, send only on validation**: validation happens in OpenCTI,
  not in CTIParsor; CTIParsor would have to reimplement it — rejected.
- **Version check only, without the find-by-name**: a second export through
  another destination row of the same platform would create a duplicate draft —
  the find-by-name reuse is what makes the second send a no-op at the platform
  level too.
