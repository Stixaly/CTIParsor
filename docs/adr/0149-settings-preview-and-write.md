# ADR-0149: preview and save of the administrable settings — the checks, the plan, the write

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1448)
**Date:** 2026-12-23
**Deciders:** maintainer
**Relates to:** ADR-0148 (registry, revisions, the job's revision), ADR-0097 (roles, audit trail), ADR-0112 and #1442
(the diagnostic a worker publishes), #1246 (numeric bounds of the environment)

## Context

ADR-0148 fixes the registry of administrable settings and the append-only revisions, and reads them back with
`GET /api/settings/llm`. Nothing yet lets an administrator see what saving a set would do before it is saved, nor
refuses a set whose values are each valid but do not fit together (a response length too short for the output
budget, a timeout longer than the job's own limit). The provider's state is not shown either: a model that does not
answer is only discovered by the next analysis.

The administration screens are #1449 (the history of revisions) and #1451 (the settings page). They call the two
routes this ADR adds; they are not part of it.

## Decision

### 1. The preview writes nothing: `POST /api/settings/llm/preview`

`plan(conn, values)` (`api/admin_settings.py`) answers `{revision, valid, errors, changes, warnings}`, and the route
adds `provider`. No setting and no other data is written, whatever the answer; the audit trail records the
request, as every POST (section 5).

- **errors:** each refused field and why, all at once (`validate_settings` checks every field). When no field is
  refused, the combination errors of section 2 are named instead. A refused value is never in `errors` nor in
  `changes`; an unknown name is cut to 80 characters, and at most 50 errors are named.
- **changes:** for each registry setting whose value or source differs between the active revision and the set, the
  old and the new value and source, its unit, and `applies: "next_analysis"`. A setting the set leaves out goes back
  to the deployment's value or to its default.
- **warnings:** a setting the active provider ignores (`SettingSpec.providers`), and `VLLM_ENABLE_THINKING` on a
  `LLM_MAX_OUTPUT_TOKENS` budget below 8192. A warning does not make a set invalid.

### 2. Three combinations are refused, on the effective values

`check_combination` reads the values a new analysis would use (the set, else the deployment, else the default). A
rule applies only when one of its keys is in the set, and names only the keys of the set it breaks; the empty set
always passes.

- **R1:** `LLM_MAX_RESPONSE_LENGTH` is at least 4 times `LLM_MAX_OUTPUT_TOKENS` (a valid answer longer than the
  response length is cut and its block lost, `pipeline.stage3_llm`).
- **R2:** `LLM_TIMEOUT` is not above `WORKER_JOB_TIMEOUT` (1800 by default, as `api/worker.py` reads it; 0 is no limit).
  The rule reads the variable of the API's environment; `api/worker.py` is not imported.
- **R3** (added by #1451): `LLM_RETRY_MAX_DELAY` is not above `WORKER_JOB_TIMEOUT`, for the same reason. Only a value of the
  set is refused. When the total time is computed from a new `LLM_TIMEOUT`, the preview warns instead: the
  deployment accepts that timeout too, and a revision saved before this rule must stay restorable.

A save runs the same checks and writes nothing when one fails (section 4).

### 3. The provider's state comes from the diagnostic already published

The preview never probes the provider. Its `provider` is `{name, state, detail}`, read from the diagnostic of
ADR-0112 that a running worker published (#1442, role `api`, through the same reader as `GET /api/llm/diagnostic`),
or, in role `all`, from the local cache while it is fresh (60 seconds, the cache's own rule):

- `ok` when the published probe reached the configured model, `failed` when it did not (unreachable, absent model,
  timeout, refused redirect), `unknown` when nothing was probed or no worker has published.

**An unavailable probe never makes a set invalid**: `valid` depends on the fields and the combinations only.

### 4. The save: one revision or nothing

`PUT /api/settings/llm` takes `{values, expected_revision, reason}`. `expected_revision` is an integer or `null`
(a boolean is refused). The order is:

1. the fields (`validate_settings`), then the combinations (`check_combination`): a refusal is a 422 whose body is
   `{detail, errors}`, with the refused field names and why, never a value; nothing is written;
2. under the advisory lock, the active revision must be `expected_revision`, else 409 `{detail, active_revision}`;
3. a set equal to the active one appends nothing: the active number is answered (`store_revision(..., if_changed=True)`).
   Without a revision, `{}` answers `revision: null` and writes nothing either;
4. otherwise the next revision is appended, and `[settings] revision <n> saved: <key names>` is logged, never a value.

The answer is the one GET gives. The author is the signed-in user (`null` when `AUTH_MODE=off`). `reason` is at most
500 characters, checked by `store_revision` as before.

`store_revision` gains the optional `if_changed` flag, false by default: without it, its behaviour and its tests
are unchanged.

### 5. Roles, audit and limits

Both routes are administrator-only (`api/auth/permissions.py`). The preview is limited to 60 requests a minute, the
save to 30. The body forbids unknown fields and takes at most 100 keys. The audit trail records each POST and PUT
(ADR-0097 item 17) with its status and no body, so the audit row of a PUT holds no value
(amended by ADR-0150: the row of a saved set holds its reason and its changes); the preview is a POST and
is audited the same way.

A body of the wrong shape (an unknown field, more than 100 settings, `values` that is not an object, no
`expected_revision`) gets the framework's 422, whose `detail` is a list; for these routes it leaves out `input`, so
what was sent is never answered back.

## Consequences

- **The screens are #1449 and #1451.** They call these routes; this ADR changes no screen.
- **Limits are evaluated with the environment of the API.** The containers share `.env` with Compose, so
  `WORKER_JOB_TIMEOUT` is the worker's too. A host install where the worker runs with another `WORKER_JOB_TIMEOUT`
  can pass R2 or R3 here and still have its job cut.
- **A preview is an audited POST.** Each preview adds one row to `audit_events`; it changes no setting.
- **A stale published answer is reported as its probe said.** A diagnostic older than 900 seconds keeps its `failed`
  or `ok` state, and `detail` says that it is old.
- **A save of the active set is a success without a row.** A client that retries a save gets the same revision back.

- **A save of the active set can be refused** when the deployment changed since and now breaks a combination with it:
  the checks run first. `{}` always passes.
- **A variable the code refuses is shown as `default`.** `GET /api/settings/llm` said `deployment` for a variable out of
  its bounds, although the code then reads its default. `LLM_TEMPERATURE` and `LLM_SEED` stay `deployment`: the code
  sends 0 for a text it refuses.

## Alternatives considered

- **Refusing `LLM_DOC_MAX_PROMPT_LENGTH` below `LLM_MAX_PROMPT_LENGTH`** (rejected): lowering the document ceiling alone
  is what `pipeline/stage3_llm.py` advises for a model with a small context.
- **Probing the provider from the preview** (rejected): every edit would open a connection to the model, and the
  worker already publishes the same probe on its own schedule (#1442).
- **Refusing a set for a provider warning** (rejected): a setting the active provider ignores is harmless. The warning
  tells the administrator, and the save keeps it.
- **Combination rules as data in the registry** (rejected for now): two rules, each reading the keys it names; a
  table would need a small language for no third rule yet.
- **The framework's own 422 for field errors** (rejected): its shape is a list of locations and messages, and the
  screens need one mapping from each field name to its reason.
