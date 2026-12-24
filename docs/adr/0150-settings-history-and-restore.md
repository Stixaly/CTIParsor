# ADR-0150: history of the administrable settings — the revisions, their comparison, a restore

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1449)
**Date:** 2026-12-23
**Deciders:** maintainer
**Amends:** ADR-0149, section 5
**Relates to:** ADR-0148 (registry, revisions, the job's revision), ADR-0149 (preview and save), ADR-0097 (roles, audit
trail)

## Context

ADR-0149 lets an administrator save a set of settings as a revision and preview it before. Nothing yet shows the
revisions that were saved before, compares two of them, or brings back an earlier set. This ADR adds the four routes
and the history panel of the Administration page.

## Decision

### 1. The history: `GET /api/settings/llm/revisions`

One page of the revisions, the newest first. `limit` is 1 to 100 (20 by default) and `before` is the cursor: the
revisions below that number. The answer is `{ active, revisions, next_before }`:

- `active` is the newest revision number, `null` when there is none;
- each revision gives its `revision`, `created_at`, `author` (the username, `null` when the author is no account or is
  unknown), its `reason`, and its `changes` against the revision before it;
- `next_before` is the cursor of the next page, `null` on the last.

Revision numbers can have gaps: the identity of the table is not reused, and a failed insert takes a number. The
revision before is therefore the greatest smaller number, not the number minus one.

A row whose values are not a JSON object is listed with no change and logged by its number, so it does not empty the
page. Comparing it, or restoring it, answers 409 with its number. No route can write such a row: a revision is
validated before it is stored.

### 2. The comparison: `GET /api/settings/llm/compare?from=<n>&to=<n>`

Each change names a setting whose override differs between the two revisions, with `old_value` and `new_value`. Revision
`0` is the state before any revision: no override. A revision that does not exist is a 404.

The comparison is of the overrides each revision recorded. A `null` value means no override, that is the deployment's
value. The deployment of an old revision is not recorded, so the comparison cannot say which value that was. A name the
registry no longer holds is not administrable: its unit is empty and its values are the stored text.

### 3. The restore: `POST .../restore/preview` and `POST .../restore`

The restore takes the overrides of an earlier revision and appends them as a new revision. Its rules:

- the values come from the database, never from the request;
- they are checked again against today's registry, bounds and combinations (`plan` for the preview, `save_checked` for
  the write). A refused field is named in a 422 and nothing is written;
- `leave_out` names the fields the administrator sets aside: each takes the deployment's value. A name in `leave_out`
  that the revision does not hold is a 422 on that name. Nothing is dropped silently;
- the new revision's reason is `Restored from revision <n>`, followed by `: <reason>` when there is one. The total is
  limited to 500 characters, and the error is on `reason`;
- a set identical to the active one appends nothing and answers 200;
- the expected revision is read under the write lock, so two restores of one revision cannot both succeed (409 for the
  second);
- the provider's state is shown by the preview only, from the diagnostic already published. A failed or absent probe
  does not block a restore;
- a running analysis keeps the revision in `jobs.settings_json` it was submitted with.

The preview is `POST /api/settings/llm/revisions/{revision}/restore/preview`. It answers the same shape as the settings
preview of ADR-0149, and writes nothing. Both restore routes answer 404 for a revision that does not exist.

### 4. The audit trail

A PUT or a restore that appends a revision records what it saved in its audit row, in `target`, beside the path
parameters (`api/audit.py`, `request.state.audit_detail`):

- `saved_revision` and `previous_revision` (the active revision the write replaced, read under the same lock);
- `reason`, the free text the administrator wrote (or the restore's reason);
- `changes`: each name whose override changed, as `[old, new]`, `null` for the deployment's value.

A refused request and a write that appends nothing record no such detail. A path parameter keeps its name and wins over
a detail of the same name: the restore's `revision` is the number the URL held, as text, as for every other route.

This amends ADR-0149, section 5, which kept every value out of the audit row of a PUT. #1449 asks for the differences
in the audit trail, and the registry is closed: it holds no secret, no address and no text of a report (ADR-0148). Only
a set that was saved is recorded, so a name or a value the API refused never reaches the row.

### 5. Roles and limits

The four operations are administrators only (`api/auth/permissions.py`, `docs/api-permissions.md` rows 71 to 74). The
restore preview is limited to 60 requests a minute and the restore to 30, as the preview and the save of ADR-0149. The
list and the comparison are reads and are not limited.

## Consequences

- **A comparison cannot show a deployment value of the past.** The history answers `null` for a name with no override,
  as the screen says: "deployment's value".
- **The history is append-only.** A restore adds a row; it never changes or removes one, so an earlier revision still
  reads as it was saved.
- **The reason is stored and audited as the administrator typed it.** It is free text of at most 500 characters, and
  holds no value of a setting unless the administrator typed one.
- **An unreadable active revision stops the settings routes.** Only a write made by hand in the database can cause
  it. The row is still listed; `GET`, `PUT` and the restore then fail and write nothing, so the way out is by hand too:
  insert a revision that holds a valid set, `{}` for the deployment's values. The table refuses an update or a delete.

## Alternatives considered

- **Restoring the values as the deployment's today** (rejected): the revision would no longer be the one the
  administrator chose.
- **Dropping a refused field silently and restoring the rest** (rejected): the administrator must see what is not
  restored, so `leave_out` names it.
- **Comparing against the effective values of each revision** (rejected): the deployment of that time is unknown, so the
  effective values would be invented.
- **Restoring through the PUT with the values sent by the client** (rejected): the client would choose the values the
  history holds, and the revision would not be the one restored.
