# REST API

Every route the FastAPI server exposes. The interactive OpenAPI docs are served
by the running app at `http://localhost:8000/docs`. A path under `/api/` that no
route matches gets a JSON 404, not the application page (`api/main.py`).

## Authentication

With `AUTH_MODE=off` (the default) no route asks for credentials. With any other mode
(`local`, `oidc`, `both`) every route except `GET /api/health`, `POST /api/auth/login`, `GET /api/auth/methods` and the two `/api/auth/oidc/` redirects does, and the role each
operation needs (ADR-0097) is listed in [api-permissions.md](api-permissions.md) and held
in `api/auth/permissions.py`; a test fails for an operation with no entry. `GET /metrics` keeps its
own rule whatever the mode: loopback clients, or the `METRICS_TOKEN` bearer (see
[operations.md](operations.md#monitoring-and-alerts)).

- **Web interface.** `POST /api/auth/login` with `{ "username", "password" }` sets the cookie
  `ctiparsor_session` (`HttpOnly`, `SameSite=Strict`, `Secure` when the request arrived over HTTPS (its scheme, or
  `X-Forwarded-Proto: https` from a proxy), 12 hours sliding, `SESSION_TTL_HOURS`) and returns the same object as
  `GET /api/auth/me`: `{ auth_mode, username, display_name, role, auth_source, csrf_token }`.
  `csrf_token` is the one to send back in the `X-CSRF-Token` header on every `POST`, `PUT`, `PATCH` and
  `DELETE` made with the cookie (403 without it). `POST /api/auth/logout` ends the session.
  A wrong password and an unknown username both answer 401 `Invalid username or password`; five
  failures for a username in 15 minutes answer 429 with `Retry-After` for 15 minutes.
- **OIDC** (`AUTH_MODE=oidc` or `both`; [deployment.md](deployment.md#sign-in-with-an-identity-provider-oidc)).
  `GET /api/auth/oidc/login?next=/path` answers 302 to the provider's authorization endpoint
  (code flow, PKCE S256, `state`, `nonce`). `GET /api/auth/oidc/callback?code=&state=`
  checks the state (single use, 10 minutes), exchanges the code, validates the ID token and answers 302 to
  `next` with the session cookie; any failure answers 302 to `/login?error=<code>` (`state`, `token`, `idp`,
  `denied`, `no_role`, `disabled`, `account` (no local account could be created for the sign-in), `config`, `busy`). Both are open and limited per client address
  (`LOGIN_RATE_LIMIT`); 404 with `AUTH_MODE=off`, 403 with `local`. `next` must be a local path, else `/`. The login sets a short-lived cookie `ctiparsor_oidc` (`HttpOnly`, `SameSite=Lax`, path `/api/auth/oidc`, 10 minutes) that ties the sign-in to the browser that started it; the callback refuses (`state`) a request without the matching cookie, and deletes it in every answer.
  `POST /api/auth/logout` ends the CTIParsor session only.
- `GET /api/auth/methods` (open) tells the sign-in page what to offer: `{ auth_mode, local, oidc }`.
  `local` is true for `local` and `both`, `oidc` for `oidc` and `both`; with `AUTH_MODE=off` both are false.
- **Users and tokens** (404 `Authentication is off` for all of them with `AUTH_MODE=off`). For an `admin`:

  | Method | Path | Description |
  |---|---|---|
  | `GET` | `/api/admin/users` | Every user: `id`, `username`, `display_name`, `auth_source`, `role`, `disabled`, `created_at`, `last_login_at`. Never a hash |
  | `POST` | `/api/admin/users` | Create a local user `{ username, role, display_name?, password }` (201). The password policy of the CLI applies (12 characters or more). 400 for a bad username, a weak password, or when local accounts are off (`AUTH_MODE=oidc`); 409 for a username that is taken |
  | `PATCH` | `/api/admin/users/{id}` | `{ role?, disabled?, display_name? }`. A change of role ends the user's sessions and revokes their tokens. Disabling ends the user's sessions and revokes no token: a disabled user's tokens are refused until the account is enabled again. Concurrent changes are applied one after the other, each on the state committed before it; a field left out keeps its committed value. 409 when an admin disables or demotes themself, and when the change would leave no enabled admin |
  | `POST` | `/api/admin/users/{id}/password` | `{ password }`: set a local user's password. It ends that user's sessions, revokes their API tokens and clears their sign-in lock. 400 for a weak password and for an OIDC user |
  | `POST` | `/api/admin/users/{id}/unlock` | No body. Lifts the user's sign-in lock from every address, without changing the password, the sessions or the tokens. Answers `{ unlocked }`: `true` when the account was locked, `false` when it was not (idempotent). 404 for an unknown user |
  | `GET` | `/api/admin/tokens` | Every token: `id`, `name`, `user_id`, `username`, `created_at`, `expires_at`, `revoked_at`, `last_used_at`. Never the secret or its hash |
  | `POST` | `/api/admin/tokens` | `{ user_id, name, days? }` (1 to 365, default 90) → 201 with the record and `token`, the only time the token is sent. 404 for an unknown user |
  | `DELETE` | `/api/admin/tokens/{id}` | Revoke a token. 404 when there is no active token with that id |

  For any signed-in user, for their own tokens only (another user's id is a 404): `GET /api/auth/tokens`,
  `POST /api/auth/tokens` (`{ name, days? }`, same answer as the admin creation) and
  `DELETE /api/auth/tokens/{id}`. A token made here carries the role of its user. Both creations
  (`POST /api/auth/tokens`, `POST /api/admin/tokens`) need a signed-in session: called with a bearer
  token they answer 403, so a stolen token cannot mint others that outlive its revocation.
- Before any route runs, a request for `/api/...` or the docs (`/docs`, `/redoc`, `/openapi.json`) without a
  valid session or token gets 401 (not for `GET /api/health`, `POST /api/auth/login`, `GET /api/auth/methods` and the two OIDC routes); the body is not read.
  `POST /api/auth/login` is also limited per client address (`LOGIN_RATE_LIMIT`, 429 with `Retry-After`).
  Rate limits count per signed-in user, or per client address when no user is resolved; sign-in always counts per address.
  A request that slides the session sends the cookie again with the new `Max-Age`; the progress stream checks
  the session or token every 60 seconds and ends with a `done` event (`error: session ended`) when it no longer holds.
- **Scripts.** `Authorization: Bearer ctp_...`, a token made with `python -m api.admin create-token`
  (shown once, 90 days by default, revocable). It needs no CSRF token. A token that is unknown, revoked or
  expired, and one whose user is disabled, answers 401.
- **401** without valid credentials; **403** below the operation's role, without the CSRF token, or for an
  operation the permission table does not list. An analyst's `DELETE /api/jobs/{id}` on a report they did not
  import (or one with no owner) is a 403: only an admin deletes it.
- `jobs.imported_by` records the user who imported a report (upload, pasted text, URL, and the same with a
  baseline); it stays empty when authentication is off.

## Jobs

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/upload` | Upload a file (multipart `file=`) and queue it. Returns `{ job_id, filename, status }`, `status` being `queued` or `processing`; 503 when the queue is full (the uploaded file and the job's baseline, if any, are removed, and the job row stays, `failed`); any other error while the job starts also removes the uploaded file, unless the job may exist ([Identical imports](#identical-imports-682)). Refused before the file is written: 400 for an unsupported extension (or a file whose type cannot be read, or a `.txt`/`.md` that is not UTF-8), 415 for content whose type does not match the extension, 507 when the free space under the uploads directory is below `UPLOAD_MIN_FREE_MB` (1024 MB by default; `api/disk_space.py`). Optional `baseline_stix` (a file) and `baseline_report_id` (a form field): a STIX 2.1 bundle to enrich (below). Optional `extraction_preset` and `extraction_types` (form fields; `extraction_types` repeated): the STIX types to extract (ADR-0117, [below](#the-stix-types-a-report-extracts-adr-0117)); 400, before anything is written, for an unknown preset, an empty or unknown type, a type not offered on this installation, or a preset and types that disagree |
| `POST` | `/api/ingest/text` | Ingest pasted text (JSON `text`, optional `title`). Stored `.html`, `.md` or `.txt` by content — pasted markup is stripped, not ingested raw. 20 chars min, 2 MB max; 400 for a text that holds a NUL character or one with no UTF-8 form (a lone surrogate), before anything is written. 503 when the queue is full, as the upload answers: the written text is removed (and so for any other error while the job starts, unless the job may exist: [Identical imports](#identical-imports-682)). Optional `baseline_bundle` (the TEXT of the STIX file) and `baseline_report_id`. Optional `extraction_preset` and `extraction_types` (JSON; `extraction_types` a list): the STIX types to extract (ADR-0117, [below](#the-stix-types-a-report-extracts-adr-0117)); 400, before anything is written, for an unknown preset, an empty or unknown type, a type not offered on this installation, or a preset and types that disagree |
| `POST` | `/api/ingest/url` | Render a URL with headless Chromium (JSON `url`, optional `enable_js`). Writes `{job_id}.pdf` (archive, shown in Review) and `{job_id}.txt` (rendered DOM text, ingested). 400 policy refusal · 502 unreachable or blank render · 503 Playwright absent, or the queue full (then the `.pdf`, the `.txt` and the metadata file are removed; so for any other error while the job starts, unless the job may exist: [Identical imports](#identical-imports-682)) · 504 timeout. Optional `baseline_bundle` and `baseline_report_id`, checked before the capture. Optional `extraction_preset` and `extraction_types` (JSON; `extraction_types` a list): the STIX types to extract (ADR-0117, [below](#the-stix-types-a-report-extracts-adr-0117)); 400, before anything is written, for an unknown preset, an empty or unknown type, a type not offered on this installation, or a preset and types that disagree, also before the capture |
| `GET` | `/api/jobs` | List all jobs (with `pipeline_mode` and `extraction_scope`, `null` for every type). Every entry also carries `entity_count` and `relationship_count`, the same values `GET /api/jobs/{id}` returns (#1272, #1361): the number of rows of the report, `0` when it has none, never `null` — both are declared on the list schema `JobSummary`, like on `JobDetail`. Optional `limit` (1 to 500) returns one page, newest first; when more jobs follow, the `X-Next-Cursor` header holds the `cursor` of the next page. `cursor` without `limit` is 400. Without `limit`, the first page of 500, newest first — when more jobs follow, the `X-Next-Cursor` header holds the `cursor` of the next page (#1233) |
| `GET` | `/api/jobs/{id}` | Get a single job (includes entity/relationship counts, `pipeline_mode`, `extraction_scope` (`null` for every type) and for an `enrich` job an `enrichment` block, below). `stages` lists what each stage did, from the stage report the worker stored (`stage`, `label`, `status`: `ran`, `skipped` or `failed`, `reason`, and `egress` for a stage that sends the report out, ADR-0097); absent for a job with no stored report. `run_config` is the same stored record without the stage report — the allow-listed `env`, the `manifest` (models, prompt fingerprint, data and package hashes) and the `stages` availability the run recorded (ADR-0094 item 13, readable from the interface per ADR-0112); it holds no secret (an allow-list, never a scan of the environment), and any `env` key matching `API_KEY|TOKEN|SECRET|BASE_URL|PROXY` is dropped server-side whatever wrote the row; `run_config` is absent for a job with no stored run config; for a job with an extraction scope it also holds `extraction_scope`, the scope the run applied |
| `GET` | `/api/jobs/{id}/baseline` | The STIX bundle the job was created from, as received, as a JSON download. 404 for a job with none |
| `GET` | `/api/jobs/{id}/baseline/intake` | What the intake made of that bundle, whole: every object left out and why. 404 for a job with none |
| `PATCH` | `/api/jobs/{id}` | Update status: `for_review`, `reviewing`, `completed` or `failed`. 400 for any other value, `uploaded` and `processing` included: the server sets those. 409 while a worker runs the job (`processing`, whatever its lease: the same refusal as DELETE, #385), 409 for a `cancelled` job — its terminal state stands until it is run again (#1150) — 409 for `completed` while the stored bundle is one Stage 5 refused (below), and 409 while a full rebuild (`quick` off) is `pending` or `running` (#1879): it completes the job when it ends, so a status set by hand would be overwritten. A quick rebuild never completes the job and does not refuse, whatever its state; nor does a `done` or `failed` one |
| `DELETE` | `/api/jobs/{id}` | Delete job, all DB rows, and all associated files. 200 `{"deleted": id}` once the rows are gone. If a file of the job cannot be removed, the answer is still 200 and adds `files_pending` (the number of files still on disk); each is retried at API start-up, on each retention sweep and by a DELETE of the same id, and the rows are in `job_file_cleanups` ([operations.md](operations.md#disk)). 404 for an unknown id (its files are retried first). 409 while a worker runs the job (`processing`): stop it or wait for it to finish |
| `POST` | `/api/jobs/{id}/cancel` | Stop a queued or processing job (#1150). Its status becomes `cancelled` and its `done` event `{"status": "cancelled"}` is stored with it: a queued job is never claimed again, a processing one stops within seconds (its subprocess notices through its hooks, the queue loop's safety net terminates what is left), and a result that arrives late writes nothing over the cancel. Returns `{ job_id, status }`. The source document is kept — the report is run again with `POST /api/jobs/{id}/rerun`; only the LLM checkpoint is cleaned up. Any analyst may cancel the processing of any report — this is a team space (ADR-0097), so there is no ownership check, and the audit log records who cancelled. 409 `the job is not queued or processing (status: …)` for any other status, 404 for an unknown id. Analyst, 10 requests/minute |
| `PUT` | `/api/jobs/{id}/priority` | Change the place of a waiting job in the queue (#683): body `{ "priority": "low" \| "normal" \| "high" }`, answer `{ job_id, priority }`. 409 once a worker has started the job, or when it no longer waits: nothing is stopped for an urgent report. 422 for another value. The rule is in [operations.md](operations.md#priority-of-a-waiting-report). `GET /api/jobs` and `GET /api/jobs/{id}` give `priority` |
| `GET` | `/api/jobs/{id}/source-info` | The source of the report as its Report states it (#978): `{ publisher, url, reliability, origin }`, each null when unknown. `origin` is `page` (a URL capture: the page's address without user name, password and fragment, and its `og:site_name` when it declares one) or `analyst`. 404 for an unknown job. See [the source of a report](#the-source-of-a-report-978) |
| `PUT` | `/api/jobs/{id}/source-info` | Replace the three values (#978): body `{ publisher, url, reliability }`, reliability `A` to `F` or null. An empty value clears it; `origin` becomes `analyst`. The write moves `review_revision`, so the stored bundle is stale until the report is finalized. 409 while the job is uploaded, queued or processing; 422 for a refused value (a publisher over 200 characters or with a control character, an address that is not http or https, or one with a user name or password); 404 for an unknown job. Minimum role `analyst` |
| `POST` | `/api/jobs/{id}/finalize` | Re-run Stages 4–5 on the accepted rows and store the bundle; sets status `completed`. `?quick=true` rebuilds the bundle and leaves the status alone (the rebuild the UI schedules after each edit). Optional `?mode=all|reviewed_only|human_only` (ADR-0111, #929) picks the export mode of the stored bundle (400 otherwise); without it the stored bundle's mode is kept, else the installation default `EXPORT_MODE`. By default the rebuild is asynchronous (#1063): the request records it in `rebuild_jobs` and a worker runs it, and the answer is 202 `{ status, review_revision, bundle_review_revision, bundle_stale }` — poll `GET /api/jobs/{id}/bundle/status` or wait for the `bundle_ready` SSE event before re-reading the bundle. With `?sync=1` the rebuild runs in the request and the answer is 200 `{ status, bundle_size, validation, export_mode }`, `validation` being `validated`, `unverified` or `unknown` (Stage 5 did not run). At most `REBUILD_MAX_CONCURRENT` synchronous rebuilds run at once in the API process: beyond, 429 `Too many rebuilds are running; try again later` with `Retry-After`. 409, only with `?sync=1`, when Stage 5 refuses the rebuilt bundle (below) or `Review decisions changed during every rebuild; finalize again once the review settles` (a review decision landed during each of the four builds — the first and three rebuilds, `_MAX_REBUILDS` in `api/worker.py`); with `?sync=1` also 500 `Finalize failed — check server logs` when the rebuild returns no bundle while the job exists (`api/routes/jobs.py`). 409 in both modes `Cannot finalize a job that is 'uploaded' | 'queued' | 'processing': wait until its run has finished` for a job the worker holds (#757), refused before any rebuild and again at publication if a worker takes the job meanwhile; 409 `Cannot finalize a cancelled job: run it again instead` for a `cancelled` job (#1150), in both modes. 404 `Job not found` when the job is deleted, before the rebuild or during it (nothing is stored, no export file is written). Two finalizes of one job can overlap: a build never replaces a bundle built from newer rows (below) |
| `GET` | `/api/jobs/{id}/bundle` | Download the STIX 2.1 bundle JSON. The header `X-Bundle-Validation` carries Stage 5's verdict: `validated`, `unverified` (the JSON schemas were missing) or `unknown` (built before the verdict was stored); `X-Export-Mode` carries the export mode the bundle was built in (`all` / `reviewed_only` / `human_only`, ADR-0111). Optional `?mode=all|reviewed_only|human_only` (400 otherwise): `reviewed_only` keeps the accepted rows, by an analyst or by the auto-accept policy; `human_only` keeps those an analyst accepted and the objects of the analyst's own STIX bundle. Without it, the stored bundle is served; with a mode the stored bundle was not built in, or when the stored bundle is older than the review (#1360), that export is built on demand from the current rows (never stored) and served with its own verdict and mode. The header `X-Bundle-Stale` (#1874) says whether the stored bundle served is older than the review: `true` or `false`, always present, on the 200 and on the 304 of a matching `If-None-Match` too; an on-demand export is always `false`. The served JSON always carries `x_ctiparsor_validation` and `x_ctiparsor_export_mode` on the Report, so the file alone says both (#930). Both the stored bundle and the on-demand export carry `Cache-Control: no-store` — the browser keeps no copy; the web UI keeps the last bundle in memory and sends `If-None-Match` itself, and a matching one gets a 304 and no body. Only the stored bundle carries an `ETag` — the sha256 of the bundle, its verdict, its export mode and its ledger; the on-demand export carries none (#1064). Optional `?attachments=omit` (default `include`, 422 otherwise) serves the same bundle without the bytes of its attached files: each `payload_bin` and each `data` of `x_opencti_files` is replaced by `x_ctiparsor_size_bytes`, the size of the file. The graph uses it, since the source document is in the bundle twice; it has an `ETag` of its own, and it is for display, not a STIX file to import (#1405). 409 when Stage 5 refused the bundle (below) |
| `GET` | `/api/jobs/{id}/bundle/status` | Whether the stored bundle is the one the job's current rows build (#1063): `{ review_revision, bundle_review_revision, bundle_stale }` — `bundle_stale` is true while a rebuild is pending, running or failed in `rebuild_jobs`, or when `review_revision` moved past `bundle_review_revision` (ADR-0086; `bundle_review_revision` is `null` when no bundle is stored yet). 404 for an unknown job. The async finalize (202, above) leaves the client to poll this route — or wait for the `bundle_ready` SSE event — before re-reading the bundle |
| `GET` | `/api/jobs/{id}/bundle/signed` | The export and its Ed25519 signature in one ZIP (#692; analyst, 10 requests/minute). Optional `?mode=…` as on the bundle route. The signature covers the exact bytes of the file in the archive ([how to check it](eval/export-signing-692.md#signed-export-from-the-application)). 404 when no signing key is configured, 503 when the configured one cannot sign (the message names the setting), 409 for a refused bundle or a stored bundle older than the review |
| `GET` | `/api/jobs/{id}/bundle/meta` | What the download will carry before the analyst chooses an export (ADR-0111, #929/#930): `{ validation, export_mode, counts: { entities, relationships } × { accepted, rejected, pending, held }, unreviewed: { entities, relationships } }` — `unreviewed` counts the rows that ship in mode `all` but not in `reviewed_only` (the pending ones). 404 for an unknown job; `validation` is `unknown` when no bundle is stored yet. `signed_export: true` is added when a signing key is configured (#692) |
| `GET` | `/api/jobs/{id}/bundle/ledger` | What Stage 4 did with each entity and relationship row when it built the stored bundle (ADR-0061): what each became, what was rewritten or dropped and why, why each generated object exists. Optional `?mode=…` as on the bundle route: the ledger of the on-demand export (its `not_reviewed` drops included). 404 when the bundle predates the ledger — a quick finalize writes one |
| `GET` | `/api/jobs/{id}/bundle/lint` | The consistency report of the stored bundle and its mapping ledger, written with the bundle (reader, 10 requests/minute); computed on demand for a bundle stored before, or when the rules changed since. Returns `findings`, exact `counts`, `truncated` and `not_evaluated` by rule, plus `skipped_objects` and `unparsable_dates`. A finding's object ID longer than 256 characters is cut to its first 256 characters and returned with the number of characters removed. If the JSON is readable but has no object list, `bundle_error` explains why all rules are marked `not_evaluated`. 404 when the job or bundle is missing; 409 for a refused bundle; 500 if the stored bundle JSON cannot be read. For a readable bundle, a missing or invalid ledger disables L04 and L08 only. See [the ledger fields checked by lint](stix-output.md#bundle-consistency-checks-963). |
| `GET` | `/api/jobs/{id}/review/unlinked-malware` | The malware rows of the review that no relationship of the stored bundle cites (#1394; reader, 10 requests/minute). `status: "ok"` returns `entity_ids`: the rows not rejected whose STIX object no relationship (as source or target) and no sighting (`sighting_of_ref`, `where_sighted_refs`, `observed_data_refs`) names, the reading L06 uses. `status: "suspended"` returns no ids and a `reason`: `bundle_missing`, `bundle_invalid` (refused, or unreadable JSON), `bundle_stale` (a row moved since the bundle was built), `ledger_unavailable` (none, unreadable, or without an entry for one of the rows), `relations_disabled` (Stage 3 did not run), `relations_degraded` (Stage 1 lost part of the text; Stage 3 failed, was degraded, or left passages unread after its retries; or the document pass failed, was cut, or found its provider not ready), `relations_unknown` (no readable stage report, or one from before unread passages were recorded). `Cache-Control: no-store`; nothing is written. 404 when the job does not exist. |
| `POST` | `/api/jobs/{job_id}/export/opencti/preview` | [Preview an OpenCTI export](#opencti-export-preview-adr-0136) for the stored, validated bundle (analyst, 10/minute). Body: `{"destination": "opencti"}`. |
| `POST` | `/api/jobs/{job_id}/push/taxii` | [Push a validated bundle to a TAXII 2.1 collection](#taxii-21-push-1023-adr-0137) (analyst, 10/minute). Target configured via environment variables. |
| `GET` | `/api/export/opencti-destinations` | The short list of administered destinations an analyst may choose from (analyst): `{"name", "max_tlp", "max_pap"}` only, sorted by name. The API token is never part of it; it lives in `OPENCTI_TOKEN_FILE`, read at each export. |
| `POST` | `/api/jobs/{job_id}/export/opencti` | Push the stored, validated bundle to an administered destination (analyst, 10/minute). The push requires the stored bundle's Stage 5 verdict to be `validated` (#1187, like the preview #1142): an `invalid`, `unverified` or `unknown` bundle is refused with 409 before any network call and without writing an `export_jobs` row, and `detail` carries the verdict (`{"validation": "invalid", "errors": [...]}` for a refused bundle, `{"validation": "unverified"|"unknown", ...}` otherwise). Body: `{"destination": "opencti"}` and, optionally, `{"bundle_sha256": "<64 hex>"}` as returned by the preview. When provided and it differs from the stored bundle's SHA-256, the push is refused with `409 "the bundle changed since the preview; preview again"` before any network call and without writing an `export_jobs` row; absent, no check (backwards compatible). |
| `GET` | `/api/jobs/{id}/summary` | The readable summary of the report (ADR-0114), below. `format=markdown` (default) answers `text/markdown` as an attachment `<report>_summary.md`; `format=html` answers `text/html` inline (printable page with a CSP). The `X-Bundle-Validation` header carries Stage 5's verdict. 404 when the job has no bundle yet, 409 when Stage 5 refused it (below), 422 for another `format` |
| `GET` | `/api/jobs/{id}/navigator` | UTF-8 ATT&CK Navigator 4.5 layer as `<report>_<domain>_layer.json` (`Cache-Control: no-store`; reader; 10/minute). Requires `domain=enterprise-attack`, `mobile-attack` or `ics-attack`; optional `mode=all`, `reviewed_only` or `human_only` follows `/bundle`, including its 404 and 409 rules. Unknown domain or mode returns 400. A domain with no techniques in the bundle returns 200 with `X-Navigator-Techniques: 0`; `X-Navigator-Skipped` counts unusable attack-patterns. `X-Navigator-Warning` can include `attack-release-unknown` and `attack-index-mismatch`, comma-separated. Unreadable bundle JSON or a missing or non-list `objects` field returns 500 (`Bundle JSON is corrupted`). An index with no tactics for the requested domain returns 503 (`ATT&CK index unavailable`). See [Navigator layer](stix-output.md#navigator-layer). |
| `GET` | `/api/jobs/{id}/source` | Stream the original uploaded file |

Job status lifecycle: `uploaded` → `queued` → `processing` → `for_review` → `reviewing` → `completed` / `failed`. A job whose worker stops heartbeating goes back to `queued` (ADR-0046). A `queued` or `processing` job can also be cancelled at any moment (`cancelled`, #1150): from there it is neither claimed nor requeued, and running it again (`POST /api/jobs/{id}/rerun`) is the way forward.

### OpenCTI export preview (ADR-0136)

`POST /api/jobs/{job_id}/export/opencti/preview` reads from an administered
destination named in the JSON body, for example `{"destination": "opencti"}`.
The minimum role is `analyst`, with a limit of 10 requests per minute. Before
contacting OpenCTI, the API requires a stored bundle with verdict `validated`,
checks the destination's TLP ceiling and applies the export size limits.
The credential in `OPENCTI_TOKEN_FILE` must have OpenCTI `KNOWLEDGE` and read
access to the relevant objects. The preview shows every analyst the id and the
primary name of the OpenCTI objects the configured token can see (even objects
not in CTIParsor): that is the point of the preview, to say "joins X". The
token is unique per instance; the administrator chooses a token whose
visibility suits all analysts of the instance (shared team space, ADR-0097).

The response contains `destination`, `bundle_sha256` for the exact stored
bytes, `checked_at` in UTC, `objects` in bundle order and `counts` for the four
states. Each named object has `stix_id`, `type`, `name` and `state`:

The push (POST `/api/jobs/{job_id}/export/opencti`) requires a stored bundle
with verdict `validated` exactly like the preview (#1187): any other verdict
(`invalid`, `unverified`, `unknown`) is refused with 409 whose `detail` carries
the verdict, before any network call and without writing an `export_jobs` row.
Both also refuse with 409 a stored bundle older than the review (`bundle_stale` in
`GET /api/jobs/{id}/bundle/status`, #1360): finalize the job, then retry.
The push takes the same body and
adds the optional field `bundle_sha256` — the value returned by the preview for
the exact stored bytes. When provided and it differs from the stored bundle's
SHA-256, the push is refused with `409 "the bundle changed since the preview;
preview again"` before any network call and without writing an `export_jobs`
row; absent, no check (backwards compatible). It is sent as the SHA-256 of the
exact stored bundle bytes, so a push reuses the preview's `bundle_sha256` and
the destination sees nothing new when nothing changed.

| State | Meaning |
|---|---|
| `new` | A complete read found no object the import would join. When OpenCTI holds the name with other accents, `reason` says so: the import creates a second object. |
| `joins` | Every match resolves to one object of the same type. The entry includes `opencti_id` and `opencti_name`. |
| `ambiguous` | More than one object matches, or a match has a different type. |
| `unverified` | The type is not covered or the lookup could not be completed and verified. The entry includes `reason`. |

Threat actor, intrusion set, campaign, malware and tool are covered; sectors
and locations are `unverified`. The lookup uses OpenCTI `eq` filters on names
and aliases (this read folds case and accents, so "CAFE" finds "Café"), then
local attribution by the comparison key. An import ignores case and outer blanks only, so an
object that differs by its accents is not a `joins` (measured on 7.261215.0,
[results](eval/opencti-preview-1142.md)). The lookup refuses redirects and is bounded to
20 seconds of lookup time, at most 20 requests, 50 names per batch and four
pages per batch. A failed or truncated read is never reported as `new`. The
preview changes neither the bundle nor OpenCTI, creates no `export_jobs` row
and returns no aliases from the destination.
A returned node is matched to the requested names by a comparison key: NFKD,
the Latin combining marks U+0300 to U+036F removed, then lowercased. What OpenCTI
folds beyond that (for example ß, æ, ø) matches no key, so the node's batch is
`unverified`. At most one blocking operation
per destination host runs at a time, and only for the non-interruptible DNS
resolution: HTTP requests to the same host run concurrently under the global
cap of 4 and are bounded by the deadline and socket timeouts.
The API's usual POST audit trail still applies.

An unrecognized destination is `400`; a missing job is `404`; an absent,
unvalidated or oversized bundle, or a denied TLP, is `409`. An unusable
token file is `503`. The preview is advisory: asynchronous indexing, concurrent
writes, objects the token cannot see, and OpenCTI's upsert rules can make the
subsequent push differ. See [ADR-0136](adr/0136-read-opencti-before-export.md).

### TAXII 2.1 push (#1023, ADR-0137)

`POST /api/jobs/{job_id}/push/taxii` pushes the job's stored STIX 2.1 bundle
to the environment-configured TAXII 2.1 collection
([configuration.md](configuration.md#taxii-21-push-client-1023)). Minimum role
is `analyst` (`api/auth/permissions.py`), rate-limited to `10/minute`, and
logged by the API audit middleware (`audit_events`, ADR-0097). No URL,
collection, or credential is accepted in the request body.

Before any DNS resolution or network request, the route enforces:
- a stored bundle with `bundle_validation == "validated"` (ADR-0084; `409` on
  absent, `invalid`, or `unverified` bundles), not older than the review (`409`, #1360);
- `TAXII_MAX_BUNDLE_BYTES` (default 32 MiB) and bounded JSON parsing (`409`);
- fail-closed TLP against `TAXII_MAX_TLP` (default `GREEN`), checking both
  `job["tlp_level"]` (falling back to `STIX_TLP`) and STIX
  `object_marking_refs` / `granular_markings` (`409` with `error: "tlp_too_high"`
  or on unrecognized/conflicting/dangling `marking-definition` references).

The client discovers the API root via `GET <base>/taxii2/` (unless
`TAXII_API_ROOT` overrides it, rejecting cross-origin discovered roots), checks
`can_write` on `TAXII_COLLECTION_ID` via `GET <api_root>/collections/`, and
posts `{"objects": chunk}` (`Content-Type: application/taxii+json;version=2.1`)
to `<api_root>/collections/<id>/objects/` in batches of `TAXII_BATCH_SIZE`
(default 100), accepting `200` or `202` and parsing the TAXII 2.1 Status
Resource. On `enrich` mode jobs (ADR-0090), the complete bundle is pushed;
deterministic UUIDv5 STIX IDs (ADR-0066) provide server-side deduplication on
re-push.

Response (`TaxiiPushResponse`):
`{ job_id, collection_id, api_root, objects_sent, batches, status, success_count, failure_count, pending_count, status_ids, idempotency_key }`.

Error status codes: `403` (requires `analyst`), `404` (unknown job), `409` (no
validated bundle, bundle over cap, or TLP refused), `429` (rate limit), `502`
(upstream TAXII server, collection, TLS/pinning, or response error), `503`
(missing/invalid `TAXII_*` configuration, unreadable/permissive `TAXII_AUTH_FILE`,
or SSRF destination refusal). See [ADR-0137](adr/0137-taxii-21-push-client.md).

### The readable summary (ADR-0114, #695)

`GET /api/jobs/{id}/summary` renders the report as one readable document, in Markdown (`format=markdown`, the default, downloaded
as `<report>_summary.md`) or as a standalone printable HTML page (`format=html`, served inline with a
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` header and matching `<meta>`). It is generated only
from stored structured data — the job row, the stored bundle, and the `entities`/`relationships` rows read with the same
`SHIPS`/`WITHHELD` filters as every other reader — never from a model, so it cannot invent facts:

- identity and sharing: file, job id, review status, TLP, PAP, mode, dates, the bundle's validation verdict
  (`validated` / `unverified` / `unknown`, also in the `X-Bundle-Validation` header; a non-validated verdict gets a warning
  block in the document) and how many review decisions the stored bundle is behind (`review_revision` vs
  `bundle_review_revision`);
- provenance: source file, its SHA-256 (from the bundle's Report `external_references`), the author identity, the CTIParsor
  version, the stage report, and an excerpt of the report text;
- review state: complete counts per state (accepted / pending / rejected / held) and per decision origin, for entities and
  relationships;
- what ships in the bundle: the bundle's own object-type counts, then the shipping rows with their decision label
  ("pending — not reviewed" for a pending row, which ships) and quoted evidence;
- what does not ship: rejected rows, and held rows with the pipeline's reason — listed under "Not in the bundle", never as
  approved;
- coverage limits: the validation verdict, bundle freshness, the row/text caps.

Escaping and links: every report-derived value is escaped with `pipeline/markdown_text.py` in Markdown (ADR-0093 — no heading,
emphasis or autolink is created out of report text; URLs, `www.` and e-mails are defanged) and `html.escape`d in HTML, which
never emits an `<a href>` for report content. Long fields (context, evidence, held reason) are cut at 2,000 characters with a
"[truncated, N chars total]" note, the report text is an excerpt of 4,000 characters, detail tables list at most 1,000 rows with
the total in the heading; Markdown tables longer than 200 rows are split into pages with the header repeated and a
"rows X–Y of N" caption, and the HTML paginates at print time (`@page`, repeated `thead`, unbroken rows).

Errors: 404 for an unknown job or one with no bundle yet ("Bundle not yet available"); 409 with
`{"detail": {"validation": "invalid", "errors": [...]}}` when Stage 5 refused the stored bundle — the same refusal as
`GET /{id}/bundle`, the summary is a view of the bundle and is not served over a refused one; 422 for a `format` other than
`markdown`/`html`; 500 if the stored bundle JSON is corrupted. The minimum role is `reader` (docs/api-permissions.md).

### How large a request may be

Every request body is held to a budget while it arrives (`api/body_limit.py`),
before FastAPI reads a form and spools its files to disk, or reads a JSON body
whole. A `Content-Length` over the budget is answered **413** before a byte is
read. A body sent without one (chunked) is answered 413 as soon as it passes
the budget, and nothing more of it is read. The body is
`{"detail": "Request too large. <path> accepts at most N MB."}` (`N KB` under 1 MB). A
`Content-Length` that is not a number is a **400**.

| Route | Budget | With `STIX_ENRICHMENT_ENABLED=false` | Made of |
|---|---|---|---|
| `POST /api/upload` | 70 MB | 50 MB | the report (50 MB) and the bundle (20 MB) |
| `POST /api/ingest/text` | 51.5 MB | 11.5 MB | 2,000,000 characters at 6 bytes each, and the bundle at twice its 20 MB |
| `POST /api/ingest/url` | 40 MB | 64 KB | the bundle at twice its 20 MB |
| `POST /api/baselines/inspect` | 20 MB | 20 MB (the route answers 400) | the bundle |
| `POST /api/jobs/{id}/detections/export` | 8 MB | 8 MB | rule ids: 2.1 MB for every rule in the store |
| any other request | 1 MB | 1 MB | a decision, a setting, the relationship policy: 177 KB at most |

The first four budgets also count 64 KB for the form or the JSON fields around
what they carry; MB here is 2^20 bytes. The JSON routes count what `JSON.stringify`
writes, as the UI sends it: a character of the text takes at most 6 bytes
(`\u0001`), and a bundle sent as a string at most doubles (every character a
quote or a backslash). A client that also escapes non-ASCII as `\uXXXX`
(Python's `json.dumps` by default) can pass the budget with a text made mostly
of characters outside the BMP (12 bytes each), or a bundle mostly in a
non-Latin script, and gets a 413. Within its budget a route keeps its own limits:
a report over 50 MB is still a 413 (`File too large`), and so is a bundle over
20 MB; pasted text over 2,000,000 characters is a 413 too.

The detection export POSTs the ids of the rules to package, and they grow with
the rule store rather than with the report: the rules the report's ATT&CK
techniques select, those reached by its evidence alone (untagged), and the
analyst's promotions, so at most every rule in the store. On the 15 corpora of
`detection_corpora.yaml`, the two opt-in ones included (87,407 rules, measured
2026-10-26), the ids of the
38,059 rules that carry an ATT&CK tag weigh 0.94 MB, and those of every rule
2.1 MB. Every other request is held to 1 MB: the relationship policy (`PUT`,
read whole by `request.json()`) and the JSON bodies pydantic reads whole. The
largest of them the UI sends is the policy with a rule for each of the 1,369
pairs of the 37 STIX types it accepts, 177 KB; a review group's 500
relationship ids weigh 19 KB. A budget's path is
matched as the router matches it: `/api/upload%0A` reaches the upload route, so
it gets the upload's budget. A path that matches no budget gets the 1 MB, not
nothing. nginx accepts 72 MB so that it never refuses a request the API takes
(`tests/test_body_limit.py` checks it); behind another proxy, allow as much:
72 MiB, 75,497,472 bytes.

### A bundle Stage 5 refuses (ADR-0084)

Stage 5's verdict is stored with the bundle (`jobs.bundle_validation`,
`jobs.bundle_validation_errors`). When it is `invalid`, these routes answer
**409** with the same body (the asynchronous finalize, the default, is the
exception), and no route completes the job:

```json
{ "detail": { "validation": "invalid", "errors": ["…", "…"] } }
```

`errors` are the validator's first 20 messages, each cut to 500 characters. The
code is 409 and not 422, which FastAPI keeps for a request that fails
validation, with a list as `detail`.

| Route | On an invalid bundle |
|---|---|
| `GET /api/jobs/{id}/bundle` | 409: the bundle is not served, by the graph view or the download |
| `GET /api/jobs/{id}/bundle/lint` | 409: the consistency check does not run |
| `POST /api/jobs/{id}/finalize?sync=1` (`quick` or not) | 409. The rebuilt bundle is stored with its verdict, and the job is not completed: a `completed` job goes back to `for_review`, any other status stays |
| `POST /api/jobs/{id}/finalize` without `sync=1` (`quick` or not) | 202, not 409: the answer is sent before the worker rebuilds. A refused rebuild stores the bundle with its verdict and treats the job's status as above; the rebuild then ends (`bundle_ready`, it is not retried for the refusal), and `GET /api/jobs/{id}/bundle` answers 409 |
| `PATCH /api/jobs/{id}` with `{"status": "completed"}` | 409. Every other status is accepted, unless the job is `processing` or `cancelled`: then every status is refused (#385, #1150, see the routes table). While a rebuild is `running` or `pending` without `quick`, every status is refused too (409, #1879) |

A finalize never rebuilds a job the worker holds or one that was cancelled: a job that is
`uploaded`, `queued`, `processing` or `cancelled` answers 409 before any work, and a worker that
takes the job while the rebuild runs makes the publication refuse (the job keeps the
worker's status, and the bundle, ledger, verdict and export file are not written).

`GET /api/jobs/{id}/bundle/ledger` ignores the verdict. A finalize whose
bundle Stage 5 accepts replaces it. A bundle built before the verdict was
stored (or when Stage 5 did not run) has none: it is served as before, with
`X-Bundle-Validation: unknown` — and, like every served bundle, stamped
`x_ctiparsor_validation: "unknown"` on its Report, so the downloaded file says
it too (ADR-0111, #930).

### What rebuilds the stored bundle

Only a finalize (`POST /api/jobs/{id}/finalize`) rebuilds it. A `PATCH`, a `POST` or a `DELETE` on an entity or a
relationship, in bulk or not, changes the rows and leaves the stored bundle as it was: `bundle_stale` becomes true in
`GET /api/jobs/{id}/bundle/status`. A script makes all its changes, then sends one finalize. Several finalize requests that
arrive before the worker starts give one rebuild. The review page sends its own, 4 s after the last change (ADR-0086, amendment of
2026-12-27).

### Two finalizes of one job (ADR-0086)

The review page schedules a quick finalize 4 s after each edit, and the
Finalize button runs another, so two can overlap. Each reads the job's rows in
one snapshot, with the job's `review_revision` (a counter bumped by every write
to its entities and relationships), and publishes its bundle, ledger, verdict
and build record in one conditional `UPDATE`. A build whose rows are older than
the stored bundle's is refused:

- nothing is published, and the response describes the **stored** bundle
  (`bundle_size`, `status`, `validation`);
- a full finalize completes the job with that stored bundle, unless its verdict
  is `invalid`; in that case the 409 above carries the **stored** errors;
- the refused build's own verdict acts on nothing.

The status codes and the shape of the response do not change. Each stored
bundle names the build that made it in `jobs.bundle_build_json` (kind `run`,
`finalize` or `quick`, time, `git_rev`, policy, the captured environment
variables, manifest).

### Identical imports (#682)

`POST /api/upload` accepts the optional multipart field `on_duplicate`; `POST /api/ingest/text`
and `POST /api/ingest/url` accept the same field in JSON. Omit it or use `create` to
create a new report even if the source is already known. Use `ask` to receive
HTTP 409 for an identical source before a new job is created. All three routes
require `analyst` or `admin`, including to receive a 409.

The server stores an indexed SHA-256 of the uploaded file bytes, the stored UTF-8
paste, or the UTF-8 text rendered from the URL. It does not use a client-supplied
hash. The comparison is on exact bytes: one changed byte is a different source.
Pasted text is stored with LF line ends (CR LF and CR become LF), so a CRLF file
does not match its own pasted text, and the reverse holds too. The archive PDF of
a URL is not hashed for matching. A forced URL import captures the page again, so
its text may have changed. Reports imported before migration 31 have no fingerprint
and cannot match.

A report still `uploaded` does not match: its start failed, so no worker will run
it. A `create` import is `uploaded` from its insert until it is queued, so an `ask`
in that instant does not see it. Reruns are never blocked, and they count in `total`.

The 409 `detail` has `reason: "duplicate"`, `total`, `reports` (up to five, newest
first) and `requested` (the import's settings). Each report gives `id`, `filename`,
`created_at` and `status`, plus `tlp_level`, `pap_level`, `extraction_scope`, and
`pipeline_mode`; these four settings are also in `requested`. Null scope means all
types. Matching depends on the content alone: the settings are shown, never compared,
and the STIX baseline bundle of an enrichment is not compared either. Failed reports can
match; deleted reports cannot. To proceed, resubmit with `create`. Existing reports and
their review decisions are never copied.

With `ask`, an import waits at most 2 seconds for a lock another import holds: one of the
same content, or the queue check of another `ask` import. Then it answers 503; a retry of
the same content gets the 409. A failed duplicate check, a full queue or a failed store
also answers 503, and no job or baseline is created; the request's source files are
removed, and a 409 removes them too. When only the answer to the COMMIT is lost, the store
is read again: a job found there goes on and the import answers as usual. If the store
cannot be read either, the job may exist, so the 503 keeps the source files.
Check the list for the file name before retrying: a stored `ask` job answers 409 with its
id, and a stored `create` job is `uploaded` and does not match.

### The source of a report (#978)

The Report of the bundle names where the report comes from: its publisher, its address and the reliability the
analyst gives it. A URL capture stores the address the page was read from, and the publisher only when the page
declares it as `og:site_name`; nothing is taken from the host name or the title. The analyst sets the three values
on the review page, or with `PUT /api/jobs/{id}/source-info`. A re-run takes its parent's source.

The Report then carries an external reference `{source_name: <publisher>, url, description: "Publisher of the source
report"}` after `original_document`, or `source_page` with the address alone when no publisher is known, and
`x_opencti_reliability` with OpenCTI's label (`B - Usually reliable`, ...) when a letter is chosen. A job with no
source gives the same bundle as before.

### The STIX types a report extracts (ADR-0117)

An import may choose which STIX types the report extracts. `GET /api/extraction-scope` (minimum role `reader`) lists
what this installation offers:

```json
{"types": [{"type": "attack-pattern", "kind": "sdo"}, {"type": "url", "kind": "sco"}],
 "presets": [{"name": "everything", "types": null}, {"name": "iocs", "types": ["autonomous-system", "..."]}],
 "default": "everything"}
```

`types` is in the order of offer, `kind` being `sdo` or `sco`; `infrastructure` (an SDO) is listed only where GLiNER is
asked for it and can run. The presets are `everything` (`types` is `null`), `iocs`, `technical` and `threat-profile`.

A client sends either `extraction_preset` (a preset name) or `extraction_types` (a list of types, for a custom
choice), or both when they agree; `custom` is not a preset name a client sends. A choice that covers every type
offered, and `everything`, are the same as no choice: the job extracts every type and `extraction_scope` stays `null`.
Otherwise `GET /api/jobs` and `GET /api/jobs/{id}` return `extraction_scope: {"preset": "iocs|technical|threat-profile|custom",
"types": [...]}` and the run config records the same under `extraction_scope`. The run extracts only objects of those
types; the bundle also holds the Report with its author and markings, the `artifact` of an archived source, the
objects of an enrichment baseline, and the relationships between what it holds. Finalize builds no Indicator when
`indicator` is outside the scope, and filters nothing else: what an analyst adds by hand stays.

### Enriching a STIX bundle the analyst already holds (ADR-0090)

The three ingestion routes accept, besides the report, a STIX 2.1 bundle (the
*baseline*), and the job starts in `enrich` mode (`jobs.pipeline_mode`). The
mode is on by default; `STIX_ENRICHMENT_ENABLED=false` turns it off
(`docs/configuration.md`). With it off, a request that carries a baseline answers **400**
`STIX enrichment is not enabled on this server`, without reading it, and a
request without one is unchanged. An `enrich` job already created keeps
running and serving its baseline when the flag is turned off: the mode is
stored on the job, and only new requests are refused. The pipeline uses the
baseline: Stage 3r reconciles the extractions with it, and Stage 4 merges it
into the bundle (ADR-0090).

- `baseline_stix` (`/api/upload`, multipart) or `baseline_bundle`
  (`/api/ingest/*`, JSON string): the bundle. `baseline_bundle` is the **text**
  of the file, since the `sha256` kept is of the bytes received. An empty or
  blank bundle (and an empty `baseline_report_id`) is no baseline. The cheap
  checks on the report come first (its length for pasted text, its size for an
  upload, the URL), then the baseline is read; for a URL it is read before the
  capture, and for an upload a refused baseline removes the report file it
  came with. Nothing is stored for a request that is refused.
- `baseline_report_id`: which Report of the bundle to enrich. Required when the
  bundle holds several (**400** listing them); **400** when the bundle does not
  hold it, and when it is sent without a baseline. A bundle with no Report is
  taken whole.
- **400** when the bundle cannot be used: not UTF-8, not JSON, not a STIX 2.1
  bundle (a 2.0 one, or objects without `spec_version`), more than 10 000
  objects, a `baseline_report_id` the bundle lacks, or a chosen Report that
  stix2 refuses. **413** over 20 MB. **503** when two other bundles are being
  read already (at most two at a time per server process, whichever route they
  come by; a request waits up to 30 s for a slot): retry. An invalid *object*
  does not refuse the bundle: it is left out, with a `WARNING` log line
  (`[baseline] job <id>: dropped invalid STIX object …`, the first 200 of them,
  then one line counting the rest) and an entry in the job's intake.
- **400** when the job's `tlp_level` (or `pap_level`) is lower than the most
  restrictive marking the baseline carries. With no `tlp_level` the job gets the
  more restrictive of that minimum and the server's default `STIX_TLP` (AMBER
  when unset), so a baseline never makes a job less restricted than a job
  without one; with no `pap_level` it gets the baseline's minimum, PAP having no
  default.
- The request checks the bundle against the stix2 library only; it does not
  run the JSON schemas, so an object only they refuse is still imported at
  that point. The worker runs them (seconds per thousand objects) when the job
  starts, once, and leaves out the objects they refuse; if they refuse the
  chosen Report itself, **the job fails** with that reason (a `WARNING` in the
  log, no traceback). `enrichment.validated` says whether the worker has done it.

`GET /api/jobs/{id}` of an `enrich` job adds:

```json
"enrichment": {
  "intake": { "sha256": "…", "counts": {"malware": 3, "out_of_scope": 0}, "excluded": [{"id": "…", "type": "…", "reason": "baseline_invalid", "detail": "…"}], "excluded_total": 1, "warnings": [], "reports": [], "scope_report_id": "report--…", "min_tlp": "AMBER", "min_pap": null },
  "validated": false,
  "counts": { "entities": {"baseline_only": 2}, "relationships": {} }
}
```

`excluded` holds the first 200 objects left out and `excluded_total` how many
there are; `GET /api/jobs/{id}/baseline/intake` returns the whole stored intake
(404 for a job with no baseline). `counts` is the number of rows by
`enrichment_status` (`new`, `matched`, `baseline_in_text`, `baseline_only`); it
is empty until Stage 3r writes them. The bundle itself is not in the response.

### Baselines

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/baselines/status` | `{ "enabled": bool, "max_bytes": int, "max_objects": int }`: whether `STIX_ENRICHMENT_ENABLED` is on, and the limits |
| `POST` | `/api/baselines/inspect` | What a job would make of a bundle, without creating one. Multipart `file`, optional form field `report_id`; 10 requests a minute. Returns the intake: `sha256`, `bundle_id`, `counts` by STIX type (plus `out_of_scope`, `dangling_refs`), `excluded` (`{id, type, reason, detail}`), `warnings`, `reports` (`{id, name, published, refs}`), `scope_report_id`, `needs_report_choice` (several Reports and no `report_id`: they are in `reports`), `min_tlp`, `min_pap`. 400 when the mode is off or the bundle cannot be used, 413 over 20 MB, 503 when other bundles are being read. Stores and logs nothing; runs the stix2 checks, not the JSON schemas |

## Entities

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/jobs/{id}/entities` | List the entities of the job, ordered by type and value, capped at 5000 rows; the header `X-Truncated: true` says when rows were left out (#1233) |
| `POST` | `/api/jobs/{id}/entities` | Create an entity manually |
| `PATCH` | `/api/jobs/{id}/entities/{eid}` | Update (`accepted`, `entity_type`, `value`, `mitre_id`). 400 when `value` is sent empty or blank (an absent key leaves it unchanged). 409 when it changes `entity_type`, `value` or `mitre_id` of a row imported from the analyst's STIX bundle (`enrichment_status` `baseline_in_text` or `baseline_only`): accept or reject it |
| `DELETE` | `/api/jobs/{id}/entities/{eid}` | Remove. 409 for a row imported from the analyst's STIX bundle: reject it instead |
| `POST` | `/api/jobs/{id}/entities/accept-pending` | Accept all NULL-state entities in one query. 404 for an unknown job |
| `POST` | `/api/jobs/{id}/entities/bulk` | Bulk accept / reject / reset entities by type (see below) |

Entity rows carry `enrichment_status` (the values listed under `counts` above;
null in full mode and for an entity added by hand) and `baseline_stix_id` (the
id of the baseline object the row is or matches; null otherwise), see ADR-0090.
They also carry `held_reason` (ADR-0082): why the pipeline held a pending row
back, null otherwise. A held row ships only once accepted on its own: the bulk
and accept-pending routes skip it, and a `PATCH` labelled `human_bulk` that
accepts it gets a 409. The columns are described in
`docs/database-schema.md`.

A relationship whose `held_reason` starts with `generic link:` would ship as a `related-to` nobody decided (ADR-0146). A
`PATCH` that gives it a precise `relationship_type` also accepts it, unless the request states a decision of its own.

### Bulk entity update

```json
{ "entity_type": "malware", "action": "accept", "scope": "pending" }
```

- `action`: `"accept"` · `"reject"` · `"reset"` (back to pending)
- `scope`: `"pending"` (default, only NULL-state rows) · `"all"` (every row of that type)
- Returns `{ "updated": N, "entity_type", "action", "scope" }`

## Relationships

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/jobs/{id}/relationships` | List the relationships of the job, ordered by type, capped at 5000 rows; the header `X-Truncated: true` says when rows were left out (#1233) |
| `POST` | `/api/jobs/{id}/relationships` | Create a relationship |
| `PATCH` | `/api/jobs/{id}/relationships/{rid}` | Update (`accepted`, `source_value`, `relationship_type`, `target_value`, `evidence_text`, `evidence_label`, `start_time`, `stop_time`). 400 when `relationship_type` is sent empty or blank, or is not a valid STIX type (an absent key leaves it unchanged). 409 when it changes an endpoint or the verb of a row imported from the analyst's STIX bundle, or sends a `start_time` or `stop_time` for it: accept or reject it |
| `DELETE` | `/api/jobs/{id}/relationships/{rid}` | Remove. 409 for a row imported from the analyst's STIX bundle: reject it instead |
| `GET` | `/api/jobs/{id}/relationships/valid-types` | List valid STIX relationship type strings |
| `POST` | `/api/jobs/{id}/relationships/bulk` | Accept, reject or reset several relationships in one call: `{ "ids": [...], "action": "accept" \| "reject" \| "reset" }`, at most 500 ids. Journaled as `human_bulk` (ADR-0058), which threshold calibration does not read. Returns `{ updated, action }` |

### Relationship object

```json
{
  "id": "uuid",
  "job_id": "uuid",
  "source_value": "APT29",
  "relationship_type": "uses",
  "target_value": "Cobalt Strike",
  "confidence": 0.92,
  "accepted": true,
  "evidence_text": "APT29 was observed deploying Cobalt Strike Beacon…",
  "evidence_label": "observed"
}
```

Relationship rows returned by the list route also carry `enrichment_status`,
`baseline_stix_id` and `held_reason`, as entities do (see Entities above, and
`docs/database-schema.md`). Stage 3d holds back a claim it could not decide.

Valid `relationship_type` values, the sorted list `GET /api/jobs/{id}/relationships/valid-types` returns (`STIX_RELATIONSHIP_TYPES` in `models/schemas.py`, 35 values): `analysis-of`, `attributed-to`, `authored-by`, `based-on`, `beacons-to`, `belongs-to`, `characterizes`, `communicates-with`, `compromises`, `consists-of`, `controls`, `delivers`, `derived-from`, `downloads`, `drops`, `duplicate-of`, `dynamic-analysis-of`, `exfiltrates-to`, `exploits`, `has`, `hosts`, `impersonates`, `indicates`, `investigates`, `located-at`, `mitigates`, `originates-from`, `owns`, `related-to`, `remediates`, `resolves-to`, `static-analysis-of`, `targets`, `uses`, `variant-of`.

## Relationship policy

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/relationship-policy` | Return the current policy (or factory default) |
| `PUT` | `/api/relationship-policy` | Replace the policy (full replacement) |
| `GET` | `/api/relationship-policy/last-run` | Synthesis accounting of the newest bundle — per-rule `candidates / emitted / truncated` (ADR-0026) |

```json
{
  "version": 1,
  "global": "enforce",
  "rules": [
    { "src": "threat-actor", "verb": "uses", "tgt": "malware", "mode": "pin", "enabled": true }
  ],
  "max_pinned_edges": 200,
  "pin_budget_mode": "fair-share",
  "pin_evidence": { "mode": "cooccurrence", "window": 3 },
  "completion": {
    "alias": false,
    "reference": false,
    "transitive": true,
    "long_distance": false,
    "fuzzy_alias": false,
    "semantic_alias": false,
    "comention_identify": false,
    "max_new_edges": 200
  }
}
```

- `global`: `"enforce"` (apply rules) · `"auto"` (ignore rules)
- `mode`: `"pin"` (lock relationship type) · `"auto"` (allow free editing)

**Refused rules.** `PUT` answers **400** for a `rules` that is not an array, for a
rule that is not a JSON object, for a rule whose `src` or `tgt` is not a STIX 2.1
SDO or SCO type, whose `verb` is not a STIX 2.1 relationship type, whose `mode` is
neither `pin` nor `auto`, or whose `enabled` is not a boolean. It also refuses a
pair (`src>tgt`) that an earlier rule already has, disabled or not, and a `pin`
rule (enabled by default) whose verb STIX 2.1 does not list for that pair, since
Stage 4 would emit it as `related-to` or drop it. The message names the rule as
`'rules[i]'`.

**Factory default.** Until a policy is saved, `GET` returns
`{"version": 1, "global": "enforce", "rules": []}` and Stage 4 runs with **no
pinned rules** — only the LLM-extracted edges, the mapping helpers and Stage 4b
completion. The 27-rule model the Policy page shows on first visit is a
frontend template; it is not applied until you click Save. An `"auto"` rule
never adds an edge either — it declares the pair, nothing more. ADR-0038 moves
the default into the backend so what the page shows is what runs.

**Pin budget** (ADR-0026). A `"pin"` rule materialises every pair of its two
object types, so a single rule can generate thousands of edges;
`max_pinned_edges` bounds the total. `pin_budget_mode` decides how that budget
is split:

| Mode | Behaviour |
|---|---|
| `"fair-share"` *(default)* | max-min fair share — rules served in ascending demand order, each taking at most an equal share of the remainder, so a small rule is always satisfied in full |
| `"sequential"` | legacy first-come-first-served — the first rules in the array take everything, later ones can emit nothing |

Measured over the four bundles stored when ADR-0026 was written, switching to fair share takes
the number of rules that actually emit an edge from **20 to 46**. Every
materialised edge carries `x_evidence_label="assessed"` and `x_policy_rule`, and
the Report SDO carries `x_synthesis_stats` with the per-rule
`candidates / emitted / truncated / blocked` breakdown.

`max_pinned_edges` is a policy field but is **not offered in the Policy UI**: an
analyst cannot know the right total before reading the report, and the number
scales with report size rather than with anything they can judge. It stays as a
safety ceiling; the evidence window below is the knob the interface exposes.

**Evidence gate** (ADR-0027). `pin_evidence` decides whether a pair has to be
supported by the text at all:

| Setting | Behaviour |
|---|---|
| `"mode": "cooccurrence"` *(default)* | emit only when both objects appear within `window` sentences of each other |
| `"mode": "cartesian"` | legacy — emit every pair |
| `"window": 3` | sentence distance; reused from the ADR-0024 Phase C measurement |

The gate is **applied only to types that actually appear in prose**. Measured
over the stored bundles: SCOs, `malware`, `tool` and `threat-actor` are 91–100%
verbatim, but `attack-pattern` is 24.3% and `course-of-action` 0/344 — they come
from ATT&CK mapping, not the report — so pairs touching them always pass. An
Indicator is anchored on the values inside its `pattern` (96.3%), never on its
`name` (0%). Each emitted edge records which applied, in `x_pin_evidence`:
`cosentence`, `window:N`, `unanchorable`, or `unchecked`.

Measured effect: **18,426 → 10,278 candidate pairs**, and the share of shipped
pin edges carrying a real textual anchor goes from **0% to 32.7%**.

**`completion`** (optional) controls Stage 4b graph completion — *the analyst
specifies the link, or lets the tool decide*. A `"pin"` rule always wins over
anything inference produces, so completion never contradicts an explicit choice.

| Flag | Default | What it does |
|---|---|---|
| `alias` | `false` | **Fallback** post-hoc merge of same-object SDOs, rewiring their edges onto one node. Off because [`pipeline/aliases.py`](../pipeline/aliases.py) (ADR-0012) already canonicalises MITRE-known aliases at SDO-creation time — this only adds value for names *absent from the gazetteer*, and it is the one destructive engine. Never merges IOC-shaped names. |
| `reference` | `false` | Add MITRE-curated ATT&CK edges when both endpoints resolve to ATT&CK IDs. Labelled `reported` — expert fact, not inference. Off by default (ADR-0106, #666): the grounding pass still runs and its candidates are recorded in the ledger's `withheld` list, and the edges ship in the bundle only when this is on. |
| `transitive` | `true` | Compose two verified edges via a fixed rule table; a composition that is not a *suggested* STIX relationship is skipped. |
| `long_distance` | `false` | Stage 4c — LLM predicts links between disconnected sub-graphs. Needs a ready LLM provider; the model must quote a supporting sentence, and the quote must be in the report. |
| `fuzzy_alias` | `false` | Extend the alias merge with rapidfuzz name matching (ratio ≥ 93). |
| `semantic_alias` | `false` | Extend the alias merge with embedding cosine ≥ 0.6, catching aliases with no character overlap ("the Dukes" ↔ "APT29"). No-ops under `SKIP_HEAVY_MODELS=1`. |
| `comention_identify` | `false` | Stamp the actor × target product's co-mention edges as identified inferences — `x_inference_rule="co-mention:actor-target-lists"`, `x_evidence_label="inferred"`, out of the Report's `object_refs` — instead of shipping them as bare `reported` edges. Off by default (ADR-0135, #667); cited relations, pins, IoC associations, engine edges and baseline objects are preserved. |
| `max_new_edges` | `200` | Safety cap on edges added by grounding + inference. |

Reference edges stay out of the exported bundle unless `reference` is `true`
(ADR-0106, #666): grounding asserts *global* ATT&CK knowledge ("APT29 has used
Mimikatz"), not what this report says.

## Progress (SSE)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/jobs/{id}/progress` | SSE stream. Events: `connected`, `queued`, `stage`, `partial_graph`, `bundle_building`, `bundle_ready`, `done`. |

```
event: stage
data: {"stage":3,"label":"LLM enrichment","chunk":7,"total":22,"malware":3,"actors":2,"relationships":8}

event: done
data: {"status":"for_review"}
```

`queued` is sent when the job enters the queue, with its `status` and its
`position`: the number of queued jobs, this one included. `partial_graph` carries
the nodes and links one Stage 3 LLM chunk found, a preview that never reaches the
bundle. The stream sends `done` itself too, when a job is in a terminal status
without one, when the job is not found, and at the stream timeout.

`bundle_building` and `bundle_ready` bracket an asynchronous bundle rebuild (#1063): the
queue loop emits `bundle_building` when a worker claims the job's `rebuild_jobs` row and
`bundle_ready` when the rebuild finished — published, refused or failed — each carrying the
job's `review_revision` and `bundle_review_revision` as they stand (`api/queue_loop.py`;
both are stored events, like every one but `connected`).

## Coverage (detection)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/jobs/{id}/coverage` | Per-report coverage matrix: each technique's 0–3 score + contributing corpora. Scores come from the rules' ATT&CK tags; score 1 (telemetry only) is never produced, no data-source mapping is wired in |
| `GET` | `/api/jobs/{id}/coverage/rules` | Rules **backed by a value the report contains**, grouped by technique; rules carrying no ATT&CK tag (all YARA) arrive under `(untagged)`. Carries `tag_total` — what the unfiltered tag join would have returned (ADR-0030) |
| `GET` | `/api/jobs/{id}/coverage/{technique}/rules` | License-aware drill-down: which rules cover a technique |
| `GET` | `/api/jobs/{id}/detections/proposals` | Rules **ranked** on the report's observables + platform, with match evidence (ADR-0014) |
| `GET` | `/api/jobs/{id}/coverage/artifacts` | Indexed coverage on evidence (ADR-0025), scoring the report's technical content (hashes, addresses, paths, tool/malware identities) by whether a rule actually holds that value, staged by Pyramid of Pain, with the ATT&CK band carried un-scored to locate the intrusion in the kill chain. Not displayed by the UI yet |
| `GET` | `/api/jobs/{id}/detections/export` | Downloads the report's detection rules as a ZIP, filterable by repeatable `format`, `corpus`, `license`, `severity` query parameters (ADR-0020), where "detected" means canonical rules attachable to the report's accepted ATT&CK techniques, sharing the same archive constructor as the POST form |
| `GET` | `/api/jobs/{id}/detections/export/facets` | Rule counts and byte volumes per axis for the filter UI (ADR-0020), allowing operators to see volume and license distribution before downloading (e.g., 18,196 rules / 268 MB, 1,642 all-rights-reserved), returning `total: 0` rather than 404 for jobs without rules |
| `POST` | `/api/jobs/{id}/detections/export` | ZIP of exactly the rules in `{"rule_ids": [...]}` — the granular selection the axis filters cannot express (ADR-0022) |
| `POST` | `/api/rules/lookup` | Metadata for arbitrary canonical rule ids, bodies on demand (`include_body`, ≤ 500 ids). Not job-scoped — the proposals panel shows rules outside the report's tag join by construction |
| `GET` | `/api/detection-corpora` | Per-corpus rule counts in the store |

```json
// GET /api/jobs/{id}/coverage
{ "techniques_total": 12, "validated": false,
  "by_score": { "0": 4, "1": 0, "2": 5, "3": 3 },
  "cells": [ { "technique_id": "T1059.001", "score": 3, "corpora": ["sigmahq","team"], "rule_count": 4,
               "by_format": { "sigma":    { "rule_count": 3, "corpora": ["sigmahq","team"] },
                              "suricata": { "rule_count": 1, "corpora": ["et-open"] },
                              "yara":     { "rule_count": 0, "corpora": [] } } } ] }
```

`by_format` always carries all three format keys, so a format with no rule is an
explicit zero rather than a missing lane (ADR-0022). The `score` is deliberately
*not* per-format — corroboration is a property of the technique, not of one tool's
rule language. Drill-down rules (`/coverage/{technique}/rules`) each carry
`format` alongside `severity` and `license`.

```jsonc
// POST /api/jobs/{id}/detections/export      → 200 application/zip
{ "rule_ids": ["sigmahq:1a2b3c", "et-open:2010935"] }
// 400 if the list is empty, or if more than 500 canonical ids lie outside the
// report's coverage · 404 if no requested id is a rule of this report or a
// canonical rule of the store.
// An id linkable to the report is packaged as before. A canonical store rule the
// report does not reach (a promotion from the Detections panel, issue #366) is
// packaged too, with `"promoted": true` and no techniques in MANIFEST.json, so
// an export holds what the panel shows. Unknown and non-canonical ids are ignored.
// `/rules/lookup` already serves those bodies without job scope.
```

The GET form (axis filters) and this POST form share one archive builder, so both
produce the same layout — `rules/{format}/{corpus}__{slug}.{ext}`, `MANIFEST.json`
(licence + source per rule, plus what was excluded) and `README.txt`.

```json
// GET /api/jobs/{id}/detections/proposals?limit=200
{ "platform": "linux", "atom_index_built": true,
  "observables_total": 44, "candidate_total": 2691,
  "counts": { "direct": 17, "behavioural": 812, "weak": 1862 },
  "proposals": [
    { "id": "mthcht:…", "title": "MeshAgent Remote Access Tool", "corpus": "mthcht",
      "score": 0.94, "tier": "direct", "platform": "", "techniques": ["T1219"],
      "matches": [ { "obs_class": "image", "field": "image", "exact": true,
                     "value": "meshagent64-v2.exe", "display": "meshagent64-v2.exe",
                     "weight": 0.68 } ] } ] }
```

## ATT&CK index

The index the interface reads technique names and tactics from (ADR-0087,
amendment of 2026-10-19).

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/attack/index` | The `mitre_index.json` of the ATT&CK track the API runs (`ATTACK_RELEASE`), byte for byte: `{"techniques": [...], "tactics": [...]}`. `X-Attack-Release` names the release (`19.2`, `20.0`) — sent only when the manifest's release is numeric, as the rule of #703 requires; a non-numeric label is warned about in the logs and the header is absent (#1098). The ETag is the file's sha256 and `Cache-Control` is `no-cache`, so a matching `If-None-Match` gets a 304. A track without the file answers 404; the default track's file is never served in its place |

## LLM egress (ADR-0097)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/llm/egress` | Whether a report with the marking `?tlp=` (CLEAR, GREEN, AMBER, AMBER+STRICT or RED; absent = the default marking, `STIX_TLP`, AMBER when unset) may go to the configured providers. Returns `{ tlp, text, figures }`: `text` is the Stage 3 provider and `figures` the Stage 1f one (`null` when the vision setting names no backend), each `{ provider, host, local, allowed, reason }`, `reason` being empty when the report may go. Reads the environment only: nothing is resolved or sent. 400 for an unknown level. The New report dialog calls it to warn before the import |

### Install diagnostic (ADR-0112)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/llm/diagnostic` | The install-level LLM state (ADR-0112, issue #939), read by the Installation page (`/install`). Returns `{ provider, model, provider_configured, missing, model_probe, choices, vision, ocr, egress, stage3, configuration_doc, evaluated_by }`: `missing` lists the NAMES of the settings the provider still lacks (env var names, never values); `choices` gives the same state for each provider an administrator may choose, with its host and whether it is local (ADR-0152); `ocr` is `{ status, missing, language, used, missing_languages, installed_languages, max_pages, reason }`, the state of the worker's Tesseract (`ok`, `engine_missing`, `languages_unknown`, `language_missing` or `not_probed`; null from a worker of an earlier version), which lists the languages and reads no page (ADR-0155); `model_probe` is `{ probed, reachable, detail, status, timeout_s, available_models, suggestion }` — probed only when the provider is configured and its host is local (a hosted provider is never called from the route), under a total budget (`LLM_PROBE_TIMEOUT_S`, 3 s by default); `status` tells a server that cannot be reached, a refused access, a timeout and an absent model apart; `available_models` lists at most 50 served ids; `suggestion` is a `{ variable, value }` correction to copy, given only when one served id plausibly matches, never applied; `vision` is `{ provider, model, model_source, image_probe, probed, waived, status, reason, timeout_s, available_models, suggestion }` — the image-capability probe runs only on a local vision server, under a total budget shared by its requests (`VISION_PROBE_TIMEOUT_S`, 10 s by default); probe HTTP errors carry the status code only (never the response body, which a server may echo with the Authorization header) and credential-looking fragments are redacted from every string served; `egress` is the `/api/llm/egress` answer for the default marking; `stage3` is `{ would_run, provider_ready, egress_allowed, reasons }`. **No secret in the response**: no API key, no base URL — provider and model names, the host the egress record already exposes, booleans, and setting names. `evaluated_by` is `{ role, state, built_at, workers, divergent }` (#1442): with `CTIPARSOR_ROLE=api` the route probes nothing and serves the newest answer a running worker published, `state` being `current`, `stale` (more than 900 s old), `pending` (nothing published yet) or `no_worker`; `divergent` names the fields on which the running workers disagree. In role `all` the answer is computed here and cached 60 s per setting set. Reader |
| `POST` | `/api/llm/diagnostic/refresh` | Ask for a new diagnostic (#1442): with `CTIPARSOR_ROLE=api` the request is recorded and a worker publishes again within a few seconds; in role `all` the cache is dropped. Answers 202 with `{ requested_at }`; 429 beyond 10 requests a minute. Reader |
| `POST` | `/api/llm/inference-test` | Ask a worker to test the text model and the vision model now (#1445). The test sends its own short prompt and its own generated image. Without a body it uses the active settings; `{ provider, model }` tests that pair before it is saved (ADR-0152, #1450), with `vision_provider` and `vision_model` to test a pair for the figures in the vision step (ADR-0155, #1452), and answers 422 when the deployment does not allow the provider or the model name is refused. A queue loop takes the request and runs each step in a child process, under `INFERENCE_TEST_TIMEOUT_S`. Answers 202 with `{ request_id, requested_at }`; 409 `no worker is running` (nothing is written) when no worker has a recent heartbeat, and 409 when a test is already queued or running; 429 with `Retry-After` when the last one ended less than 30 s ago; rate-limited to 5 a minute. A hosted provider is called by this test only when the TLP policy allows the default marking, and only because an administrator asked for it. Admin |
| `GET` | `/api/llm/inference-test` | The state of the last test (#1445): `{ state, request_id, requested_at, started_at, finished_at, worker_id, candidate, vision_candidate, text, vision }`. `candidate` is the `{ provider, model }` the test was asked for, null for the active settings; `vision_candidate` is the pair asked for the figures, null when none was. `state` is `none`, `queued`, `running`, `done` or `expired` (never taken within a minute, or taken and not finished within 2 x budget + 30 s). Each step is `{ status, provider, model, duration_ms, detail, structured, probe_waived }`: `status` is `ok`, `not_configured`, `not_allowed`, `egress_refused`, `disabled`, `timeout`, `unreachable`, `access_denied`, `model_absent`, `http_error`, `incompatible`, `empty_answer`, `truncated`, `invalid_answer`, `wrong_answer` or `failed`; `structured` is `json_schema` when a schema was sent; `probe_waived` is true for the vision step when `VISION_ASSUME_CAPABLE` waives the probe. `text` and `vision` are null until known. `detail` is a fixed sentence for the status, plus an HTTP code or a budget: never an exception message, a URL, a key, the prompt or a model answer. Starts nothing and writes nothing. Reader |

```json
// GET /api/llm/diagnostic on a fresh install (LLM_PROVIDER=anthropic, no key, STIX_TLP unset)
{ "provider": "anthropic", "model": "claude-sonnet-5-5", "provider_configured": false,
  "missing": ["ANTHROPIC_API_KEY"],
  "model_probe": { "probed": false, "reachable": null, "detail": "not probed: the provider is not configured (missing: ANTHROPIC_API_KEY)",
                   "status": "not_probed", "timeout_s": null, "available_models": [], "suggestion": null },
  "vision": { "provider": "anthropic", "model": "claude-haiku-5-5", "model_source": "default", "image_probe": false,
              "probed": false, "waived": false, "status": "not_probed", "reason": "no ANTHROPIC_API_KEY",
              "timeout_s": null, "available_models": [], "suggestion": null },
  "egress": { "tlp": "AMBER",
    "text": { "tlp": "AMBER", "provider": "anthropic", "host": "api.anthropic.com", "local": false, "allowed": false, "reason": "TLP:AMBER forbids …" },
    "figures": { "…": "…" } },
  "stage3": { "would_run": false, "provider_ready": false, "egress_allowed": false,
              "reasons": ["the anthropic provider is not configured — missing: ANTHROPIC_API_KEY", "TLP:AMBER forbids …"] },
  "configuration_doc": "docs/configuration.md#qualified-for-10",
  "evaluated_by": { "role": "all", "state": "current", "built_at": null, "workers": [], "divergent": [] } }
```

## Audit trail (ADR-0097)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/audit` | The audit records, newest first, admin only. Query: `user` (a username), `route` (a route template), `outcome` (`ok`, `refused`, `error`), `since` and `until` (ISO 8601; `until` is exclusive), `limit` (1 to 500, default 100), `cursor` (the `X-Next-Cursor` of the previous page). Each record has the fields of [operations.md](operations.md#audit-trail): `id`, `at`, `request_id`, `user_id`, `username`, `role`, `auth`, `method`, `route`, `target`, `status`, `outcome`, `client`, `attempted`. A reader or analyst gets 403. 400 for a time that is not ISO 8601 or a malformed cursor |

## Webhooks (#684, ADR-0157)

Administrator only. The events, the signature and the duty of the receiver are in [webhooks.md](webhooks.md).

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/webhooks` | The registered webhooks: `name`, `url`, `key_id`, `events`. Never a key |
| `POST` | `/api/webhooks` | Register one: `{ "name", "url", "key_id", "events" }`; without `events`: `job.for_review`, `job.completed`, `job.failed`. 400 when the address is refused or the key cannot be read, 409 when the name is taken |
| `PUT` | `/api/webhooks/{name}/key` | Sign with another key from the next attempt on: `{ "key_id" }` |
| `DELETE` | `/api/webhooks/{name}` | Remove it, with its deliveries |
| `GET` | `/api/webhooks/{name}/deliveries` | Its last deliveries, newest first: `state` is `pending`, `delivered` or `dead`. Filters: `state`, `limit` (100, 500 at most) |
| `POST` | `/api/webhooks/{name}/replay` | Send its dead deliveries again, with the same event ids: `{ "queued" }` |

## Queue

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/queue/status` | Backlog and worker liveness (ADR-0048, ADR-0094 item 7): job counts by status, oldest-queued age, every queue loop that runs (`busy`, `idle`, or `stale` once its heartbeat is older than `WORKER_LEASE_TIMEOUT_S`) and a summary of the live ones and their free slots ([operations.md](operations.md)). With `AUTH_MODE` other than `off` it needs a reader (`Authorization: Bearer ctp_…` or a session); only `GET /api/health` is open (`api/auth/permissions.py`). |
| `GET` | `/api/health` | Liveness and readiness of the API: `{"status": "ok"}` with 200, or `{"status": "degraded", "detail": "job store unreachable"}` with **503** when the job store does not answer. The image's `HEALTHCHECK` calls it, and a host monitor should check the status code, not the body. It says nothing about the workers: `/api/queue/status` does. Unauthenticated. |

```json
// GET /api/queue/status
{ "role": "api", "backend": "postgresql",
  "counts": { "queued": 2, "processing": 1, "failed": 0, "for_review": 12, "completed": 40 },
  "queue": { "depth": 2, "max_depth": 50,
             "oldest_queued_job_id": "3f2a...", "oldest_queued_seconds": 42.5 },
  "workers": [ { "worker_id": "worker-1:7:a1b2c3", "state": "busy", "role": "worker",
                 "max_concurrent": 1, "app_version": "0.2.0",
                 "started_at": "2026-11-01T08:00:02.512345+00:00", "running_jobs": 1,
                 "heartbeat_seconds_ago": 3.2, "oldest_heartbeat_seconds_ago": 3.2, "stale": false } ],
  "worker_summary": { "alive": 1, "busy": 1, "idle": 0, "stale": 0, "capacity": 1, "idle_slots": 0 } }
```

Each queue loop writes its row in `worker_heartbeats` at start and every
`WORKER_HEARTBEAT_S`, busy or idle, and deletes it when it stops cleanly; a row
silent for an hour is deleted. `running_jobs` is counted from the jobs in
`processing`. A worker that holds a job but wrote no row (a version before
schema version 14) is listed with `role`, `max_concurrent`, `app_version` and
`started_at` at `null`. `capacity` is the sum of `max_concurrent` over the live
workers, `null` when one is unknown or unlimited.

Changed with schema version 14 (ADR-0094 item 7), for a client of the earlier
answer: `workers` also lists the idle workers, so it is no longer empty while
no report runs; `stale` compares with the lease the latest heartbeat of the
worker's row or of its jobs (before: of its jobs only), which
`heartbeat_seconds_ago` gives; and `oldest_heartbeat_seconds_ago`, the oldest
heartbeat of its jobs, is `null` for a worker that runs none.

## Search (ADR-0115, #688)

Paginated search across the stored reports, minimum role `reader` — it reads
nothing `GET /api/jobs` and the job routes do not already read (ADR-0097: one
team, shared data).

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/search` | The reports that match `?q=`, newest first. Query: `q` (1-512 characters, required), `limit` (1-100, default 20), `cursor` (the `X-Next-Cursor` of the previous page). Each hit is `{"job_id", "filename", "status", "tlp_level", "pap_level", "created_at", "matches": [...]}`; each match is `{"source", "field", "match", "value", "entity_type", "snippet"}` with `source` one of `report`, `filename`, `entity`, `relationship`, and `match` one of `exact_ioc`, `text`. Pages follow `created_at DESC, id DESC` (keyset, no OFFSET); when more reports follow, the header `X-Next-Cursor` holds the cursor of the next page and is absent on the last one. The answer has **no total count**, and each hit carries at most 5 matches, each snippet at most 240 characters: nothing is learned from the shape of an answer but the page itself. Rate-limited to 120 requests per minute **per client**, keyed by the socket address (`request.client.host`) — never by `X-Forwarded-For` or any other header, so the bucket cannot be spoofed; behind the nginx `proxy` profile every browser client therefore shares the one bucket keyed by nginx's address (429 with `Retry-After`). 400 for a blank `q` (after trimming), a `q` holding a NUL or a lone surrogate, or a malformed `cursor`; 422 for a missing/empty `q`, a `q` over 512 characters, or a `limit` outside 1-100 |

Matching, on the fields that are really stored: an **exact IoC**, defanged or
not — `lower(value) = lower(q)` or `= lower(refang(q))` on `entities.value`,
`relationships.source_value` and `relationships.target_value` (the pipeline
refangs before storing, so stored values are live; `evil[.]com` finds
`evil.com`); and **full text** — `to_tsvector('simple', report_text) @@
plainto_tsquery(...)` on `jobs.report_text` (GIN index, migration 23), plus
case-insensitive substring on `jobs.original_filename`, `entities.value`,
`entities.context`, `entities.mitre_id`, `relationships.source_value`,
`relationships.target_value` and `relationships.relationship_type`. The
substring test is `strpos`, so `%` and `_` are literal: a hostile query cannot
turn into a wildcard. Snippets are plain-text excerpts of the stored text around
the match — render them escaped, never as HTML (the web UI does). A report-text
snippet comes from `ts_headline` and may omit characters the report itself
contained around the matched terms. Measured on the test database (500 reports,
40 MB of report text, 10 000 entities): exact IoC 0.03 ms with the index against
2.2 ms without; a search page 412 ms before the GIN index, the index making the
full-text part independent of the stored volume. Latency target: a page under
500 ms with up to ~1 000 stored reports.

## Settings (LLM)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/settings/llm` | The administrable LLM settings (ADR-0148, #1447): `{ revision, provider, choice, vision_choice, ocr_lang, max_attempts, settings }`. `revision` is the active revision, `null` without one; `provider` is the text provider in use; `choice` is `{ provider, model, source, deployment_provider, deployment_model, allowed, model_keys, refused }` (ADR-0152, #1450): `allowed` are the providers that may be chosen, `model_keys` the setting that names each one's model, and `refused` is true when the active revision names a provider the deployment no longer allows; `vision_choice` is `{ provider, model, source, deployment_provider, deployment_model, allowed, refused }` for the figures, `provider` being `auto`, `none` or a provider, and `ocr_lang` is `{ value, source, deployment_value }` (ADR-0155, #1452); `max_attempts` is how many times a failed call is tried in all, which is fixed. Each setting has `key`, `value` (what a new analysis would use), `source` (`revision`, `deployment` or `default`), `deployment_value`, `default`, `bounds`, `unit`, `kind`, `group`, `description`, `providers` (the ones that read it, `null` for all), `has_effect` (false when no provider in use reads it, #1451) and `applies` (`next_analysis`: a running analysis is never changed). No secret and no server address is in the registry. Admin |
| `POST` | `/api/settings/llm/preview` | Says what saving `{ values }` would do, and writes nothing (ADR-0149, #1448): `{ revision, valid, errors, changes, choice_change, vision_choice_change, ocr_lang_change, warnings, provider }`. `choice_change` is `{ old, new }`, each `{ provider, model, source }`, or null when neither changes. `values` holds `LLM_PROVIDER` and that provider's model setting together, or neither; a new pair is an error on `LLM_PROVIDER` until a worker's inference test of it passed, less than 15 minutes before. `VISION_PROVIDER` and `VISION_MODEL` follow the same rule on the vision step of the test, and `OCR_LANG` is refused when a running worker lacks a language (ADR-0155, #1452): `vision_choice_change` is `{ old, new }`, each `{ provider, model, source, figures_provider, figures_model }` where the last two say where the figures go, and `ocr_lang_change` is `{ old, new }`; each is null when nothing changes. `valid` is false only for a refused field or an incompatible combination; `errors` maps each refused field to its reason and never shows its value (an unknown name is cut to 80 characters, 50 at most); `changes` lists each setting whose value or source would change, with its old and new value and source, its unit and `applies`; `warnings` name a setting that no provider in use reads, vLLM thinking on an output budget below 8192 tokens, and a total retry time that is not above `LLM_TIMEOUT` or, when computed from it, that is above `WORKER_JOB_TIMEOUT`. `provider` is `{ name, state, detail }`, `state` being `ok`, `failed` or `unknown`, read from the diagnostic a worker already published (or the local cache), never probed; an unavailable probe does not make a set invalid. Admin |
| `PUT` | `/api/settings/llm` | Saves `{ values, expected_revision, reason }` as one revision (ADR-0149, #1448). `expected_revision` is the active revision read before (an integer, or `null` without a revision). Answers the same body as `GET /api/settings/llm`. A set equal to the active one appends nothing. Refused as a whole with 422 `{ detail, errors }` when a field or a combination is invalid, or the reason is too long or holds a character the database cannot store; a body of the wrong shape gets the usual 422, whose `detail` is a list, without the values sent; 409 `{ detail, active_revision }` when another write came first. Rate-limited to 30 a minute, the preview to 60. Admin |
| `GET` | `/api/settings/llm/revisions` | The history of the settings, newest first (ADR-0150, #1449): `{ active, revisions, next_before }`. Query `limit` (1 to 100, 20 by default) and `before` (the cursor of the next page). Each revision gives `revision`, `created_at`, `author` (the username, `null` when unknown), `reason` and `changes` against the revision before it. Admin |
| `GET` | `/api/settings/llm/compare` | `?from=<n>&to=<n>`, where `0` is the state before any revision: `{ from_revision, to_revision, changes }`, each change `{ key, old_value, new_value, unit, administrable }`. `null` is the deployment's value, which is not recorded for an old revision. 404 when a revision does not exist. Admin |
| `POST` | `/api/settings/llm/revisions/{revision}/restore/preview` | Says what restoring the revision would do, with `{ leave_out }` (at most 100 names). The same answer as `POST /api/settings/llm/preview`: `valid`, `errors` (a refused field, or a name of `leave_out` the revision does not hold), `changes`, `warnings`, `provider`. Writes nothing. 404 when no revision has the number. 60 requests a minute. Admin |
| `POST` | `/api/settings/llm/revisions/{revision}/restore` | Appends the values of the revision as a new revision, with `{ expected_revision, reason, leave_out }`. The reason is stored after `Restored from revision <n>`. Answers the body of `GET /api/settings/llm`. 422 names each refused field (`leave_out` sets it aside), 409 answers a stale `expected_revision`, 404 a missing revision. A set identical to the active one appends nothing. 30 requests a minute. Admin |

## Settings (corpora)

Manages the gitignored local overlay only — the committed registry is never edited by the app.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/settings/corpora` | List configured corpora (committed + overlay) with rule counts |
| `GET` | `/api/settings/formats` | Lists known formats (union of compiled adapters and configured corpora) with `available`, corpus count, and rule count for each, ensuring corpora of uncompiled formats remain visible in the UI instead of disappearing |
| `POST` | `/api/settings/corpora` | Add a corpus to the local overlay, accepting an `adapter` field (`sigma`, `suricata`, or `yara`); corpora with uncompiled adapters are accepted but marked `adapter_available: false` and contribute no rules until landed (ADR-0019) |
| `DELETE` | `/api/settings/corpora/{name}` | Remove (or disable, if committed) a corpus. 404 if the corpus is unknown |
| `PATCH` | `/api/settings/corpora/{name}` | Enable or disable a corpus without losing its configuration (body: `{"enabled": bool}`), existing because deletion writes a disable for committed registry corpora with no UI reactivation path, as ADR-0015 delivered seven disabled corpora inaccessible without this endpoint; returns 404 if the corpus is unknown |
| `POST` | `/api/settings/corpora/{name}/sync` | Clone/pull the git repository, or download and extract the tarball, of a single public corpus and re-ingest the store, exposing the same network step as `scripts/sync_corpora.py` for the "Redownload" button, restricted to PUBLIC corpora so private git credentials never transit the application (ADR-0006), blocking until the git operation completes. Answers 409 without running git when the folder at `path` is not the clone of the corpus's `git` remote (a folder of another clone, a plain folder inside another checkout, or a clone whose `origin` differs, #367); the folder is removed by hand, never by this endpoint. The 200 answer adds `rules` (the rules written for this corpus), `file_errors` (the files that were not fully read, each `{"path", "error"}` relative to the corpus folder; `[]` when all were read) and `detail`. When the download succeeded but the rebuild skipped this corpus (its `subdir` is missing under `path`, or `path` is not downloaded), it answers 422 with a `detail` that names the reason (`downloaded, but not re-imported: …`); the rules indexed before are kept (#374) |
| `POST` | `/api/settings/corpora/rebuild` | Re-ingest all enabled corpora from their local clones. The answer is the rebuild summary: `written` (rules per corpus), `total`, `removed`, `skipped` (corpus names not re-imported), `skip_reasons` (`{corpus: reason}` for each skipped corpus, #374), and `file_errors` (`{corpus: [{"path", "error"}]}` for each corpus with files not fully read, #373) |

## NER thresholds and entity overrides

The confidence cutoffs and the deny / promote lists that grow from the analysts'
decisions (ADR-0051, ADR-0052).

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/thresholds` | The NER confidence cutoffs in force (ADR-0051): each stage's default, the worker's auto-accept level and control-sample rate, `auto_accept_audit` (per source and type, the share of control-sample entities analysts confirmed — ADR-0058), and every stored per-(source, entity_type) override with its provenance |
| `POST` | `/api/thresholds/recalibrate` | Fit P(accepted \| score) per (source, entity_type) from the analysts' decisions and propose the cutoff at which it reaches `target_precision` (default 0.90, needs `min_samples` = 200 decisions); a dry run unless `"apply": true`. Reads only one-at-a-time analyst decisions unless `include_bulk` / `include_legacy` (ADR-0058), and returns `excluded_by_origin` |
| `PUT` | `/api/thresholds/{source}/{entity_type}` | Hand-set one cutoff (`origin: manual`) |
| `DELETE` | `/api/thresholds/{source}/{entity_type}` | Remove an override; the stage default applies again |
| `GET` | `/api/overrides` | The deny / promote rows grown from analyst decisions (ADR-0052), filterable by `status` (`candidate` \| `active` \| `ignored`) and `action` (`deny` \| `promote`); only `active` rows act |
| `POST` | `/api/overrides/promote` | Propose rows from the decisions: `deny` for a value rejected ≥ `min_rejections` times in ≥ `min_jobs` reports in ≥ `share` of its reviews, `promote` for a gazetteer-type name accepted as often and unknown to the gazetteer; a dry run unless `"apply": true`, and even then stored as candidates — never activated |
| `POST` | `/api/overrides` | A hand-written rule (`term`, `entity_type`, `action`, optional `display`/`note`), active at once |
| `PATCH` | `/api/overrides/{id}` | Set a row's `status` — activate a candidate, or ignore it so the next promotion run leaves it alone |
| `DELETE` | `/api/overrides/{id}` | Remove a row |

## Routes outside the OpenAPI schema

Two routes are served outside `/api/`, so they are not in `contract/openapi.json`:

- **`GET /`** is the web interface: the built frontend (`frontend/dist`) mounted at `/` in `api/main.py`.
  It is not behind the API's sign-in check, and it is left out of the schema (`include_in_schema=False`).
  When the frontend has not been built, the same route answers a short HTML page that says so.
- **`GET /metrics`** is the Prometheus endpoint, text format 0.0.4 (`api/routes/metrics.py`). It has its own
  rule, not a role: a loopback client gets the metrics, and so does any client that sends `METRICS_TOKEN` as a
  bearer; any other client gets 403. The route is listed in [api-permissions.md](api-permissions.md) and set
  up in [operations.md](operations.md#monitoring-and-alerts).

## Internal errors and their answers

The application raises these exceptions inside its modules. A route turns each one into the answer below;
the docstring of each class says the same. The table is checked against the classes by
`tests/test_error_docstrings.py`.

| Exception | Raised when | Answer |
|---|---|---|
| `AuthError` (`api/auth/store.py`) | An account, password or token change is refused (bad username, role, password, token name or lifetime, unknown user) | 400 with the message (`api/routes/admin.py`); the admin CLI prints `refused: <message>` and exits 1 |
| `UsernameTakenError` (`api/auth/store.py`) | The username of a new account is taken | 409 with the message (`POST /api/admin/users`) |
| `LastAdminError` (`api/auth/store.py`) | A change would leave no enabled admin | 409 with the message (`PATCH /api/admin/users/{user_id}`); the admin CLI prints `refused: <message>` and exits 1 (`disable`) |
| `AuthConfigError` (`api/auth/config.py`) | An authentication setting is refused | At start-up the process does not start. In the OIDC login and callback, 302 to `/login?error=config` |
| `OidcError` (`api/auth/oidc.py`) | A sign-in is refused (`state`, `idp`, `token`, `disabled`, `no_role`, `account`, `busy`) | 302 to `/login?error=<code>`; the callback also clears the binding cookie |
| `DestinationError` (`api/opencti_client.py`) | An export destination URL is refused (scheme, host, resolved address, shape) | 400 with the message when registering the destination; affected preview objects are `unverified` if the destination address fails re-checking. In the push, a refused destination is retried like a transport failure and the final failure is a 502 with the export row. While a draft workspace is resolved (`mode: "draft"`), it is a 502 `{"error": "draft_unavailable", …}` at once, without a row (#1550). |
| `DraftUnsupportedError` (`api/opencti_client.py`) | The destination runs OpenCTI < 6.6.0: no draft workspaces, so `mode: "draft"` is refused | 409 `{"error": "draft_not_supported", …}` before any ledger row and any mutation — never a silent push to the base (#1146, ADR-0143) |
| `SigningError` (`api/export_signing.py`) | A signing setting is missing or wrong, or the key may no longer sign (retired, revoked, expired) | 503 with the name of the setting, never the key, its passphrase or a path |
| `TokenError` (`api/opencti_client.py`) | `OPENCTI_TOKEN_FILE` is unset, unreadable, not a regular file, group/other accessible, or empty | 503 without the token value, never logged |
| `ResponseError` (`api/opencti_client.py`) | The OpenCTI end is unreachable or its answer unusable (HTTP error, oversized, not JSON, too deep, too many redirects, or redirect refused (preview only)) | The push answers 502 after bounded retries and stores the error in `export_jobs`; while a draft workspace is resolved, it is a 502 `{"error": "draft_unavailable", …}` at once, without a row (#1550). Affected preview objects are `unverified`. |
| `TaxiiError` (`api/taxii_client.py`) | Base error for TAXII 2.1 client failures | Caught by the CLI (`main.py --push-taxii`) to fail the run cleanly; subclasses map to 409, 502, or 503 on `POST /api/jobs/{job_id}/push/taxii`. |
| `TaxiiConfigError` (`api/taxii_client.py`) | Missing, invalid, or unsafe `TAXII_*` configuration | 503 with the message (`POST /api/jobs/{job_id}/push/taxii`). |
| `TaxiiAuthError` (`api/taxii_client.py`) | `TAXII_AUTH_TYPE` or `TAXII_AUTH_FILE` is missing, unreadable, permissive (not chmod 600), symlinked, or malformed | 503 with a static client-facing message (never exposing path, permissions, or secret). |
| `TaxiiDestinationError` (`api/taxii_client.py`) | TAXII URL or API root refused by SSRF or scheme policy | 503 during client initialization; `TaxiiResponseError` (502) if raised during discovery or redirect re-validation. |
| `TaxiiTlpError` (`api/taxii_client.py`) | Job or bundle TLP is unrecognized, conflicting, dangling, or exceeds `TAXII_MAX_TLP` (fail-closed) | 409 (`{"error": "tlp_too_high", ...}`). |
| `TaxiiBundleError` (`api/taxii_client.py`) | Bundle is malformed or exceeds `TAXII_MAX_BUNDLE_BYTES` | 409 with the message. |
| `TaxiiResponseError` (`api/taxii_client.py`) | Upstream TAXII response is malformed, oversized, cross-origin on discovery, or violated redirect/SSRF policy | 502 with the error summary. |
| `TaxiiCollectionError` (`api/taxii_client.py`) | Target TAXII collection does not exist or has `can_write=false` | 502 with the error summary. |
| `TaxiiUpstreamError` (`api/taxii_client.py`) | Upstream TAXII server rejected the request or failed transport after bounded retries | 502 with the error summary. |
| `TaxiiTlsError` (`api/taxii_client.py`) | TLS handshake, certificate check, or `TAXII_CERT_SHA256` leaf pin verification failed | 502 with the error summary. |
| `MigrationError` (`api/migrate.py`) | The database cannot be brought to this code's schema version | The process does not start (`api.db.init_db`); `python -m api.migrate up` prints `migration refused: <message>` and exits 1 |
| `BaselineError` (`pipeline/baseline_stix.py`) | The baseline bundle cannot be used | 400 with the message in the baseline routes and at job intake; the worker marks the finalize failed with the message as the job's error |
| `InboxLayoutError` (`pipeline/inbox_drop.py`) | The folders of a drop folder are on different filesystems (#1668) | None: no route uses it. `scripts/inbox_drop_worker.py` prints the message and exits 2 |
| `ModelIntegrityError` (`pipeline/model_pins.py`) | A file of an NLP model is missing, or is not the one of `requirements/nlp-models.toml` | None: no route uses it. The bootstrap prints the message and goes on, or exits 1 with `--strict`; in a report, the stage of that model is skipped |
| `BundleInvalidError` (`api/worker.py`) | The rebuilt bundle fails the Stage 5 schemas | 409 on `POST` finalize with `sync=1` (202 without it, the worker rebuilds later) and `{"validation": "invalid", "errors": [...]}`; the job is not completed and `GET` bundle answers 409 |
| `FinalizeOvertaken` (`api/worker.py`) | Review decisions changed during every rebuild | 409 on `POST` finalize with `sync=1`; finalize again once the review settles |
| `FinalizeRefused` (`api/worker.py`) | The job is `uploaded`, `queued` or `processing` (#757) | 409 on `POST` finalize, `detail` a text naming the status; nothing is rebuilt, published or written |
| `CaptureError` (`pipeline/web_capture.py`) | A URL is invalid or a page cannot be captured | 400 for a URL refused at intake or in corpus settings; 502 when a capture fails |
| `CaptureUnavailable` (`pipeline/web_capture.py`) | The browser cannot run on this server | 503 |
