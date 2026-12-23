# ADR-0112: A first run without an LLM is visible and guided

**Status:** Accepted (2026-12-06)
**Date:** 2026-12-06
**Deciders:** maintainer
**Relates to:** issue #939; ADR-0100 (the qualified configuration, whose variables live
in `docs/configuration.md#qualified-for-10`, not in `.env.example`); ADR-0094 item 13
(the run config a run records) and ADR-0059 (the stage report); ADR-0097 (TLP egress,
whose verdicts the diagnostic reuses); ADR-0104 (a stage that could not do its work says
so — the banners are the install-level counterpart); `docs/support-policy.md`

## Context

A fresh install as shipped (`LLM_PROVIDER=anthropic`, no key, `STIX_TLP=amber`) runs the
pipeline and produces a valid bundle, but Stage 3 never runs, so the bundle holds no
technique selection, no LLM relationships and no figure reading — the very things the
README advertises — and nothing on screen says why (issue #939). The stage report records
the skip (`GET /api/jobs/{id}` → `stages`), but only in the report's detail, and the run
config records `stages.llm: false`, but nothing surfaces either at install level.

The issue asks for: (1) a visible "no LLM configured" state with what the result is
missing, on the dashboard and on each report processed without an LLM; (2) a diagnostic
route answering provider configured, model reachable, image probe passed, network egress
allowed for the default TLP — no secret; (3) an "Installation" page reading that route;
(4) one documented "qualified configuration" path (ADR-0100's variables, to copy); (5)
the run's effective configuration readable from the interface (ADR-0094 item 13).

## Decision

**1. The diagnostic is its own route, `GET /api/llm/diagnostic` (reader), not an
   extension of `GET /api/health`.** Health stays open, cheap and body-stable
   (`{"status": "ok"}`, the Docker HEALTHCHECK reads only the status code); the diagnostic
   carries install posture (provider, host, probe answers) that an unauthenticated caller
   should not read, and it may take seconds (a bounded local probe). It answers:

   ```
   provider, model, provider_configured, missing[],
   model_probe { probed, reachable, detail },
   vision { provider, model, image_probe, probed, waived, reason },
   egress { tlp, text, figures }          — the /api/llm/egress answer for the default marking
   stage3 { would_run, provider_ready, egress_allowed, reasons[] },
   configuration_doc                      — "docs/configuration.md#qualified-for-10"
   ```

   **No secret in the response**: no API key, no base URL — provider and model names, the
   host (which the egress record of `GET /api/llm/egress` already exposes), booleans, and
   the NAMES of the missing settings (`missing`). Error details are reduced to an HTTP
   code or an exception class, never the URL that failed. This mirrors the allow-list
   discipline of `api/run_config.py` (`_CAPTURED_ENV`): adding a field to the answer is a
   deliberate act.

   **Only local providers are probed.** `model_probe` asks a local server's `/v1/models`
   (vLLM, Ollama, LM Studio all serve it) with a 3 s bound (one request) and checks the
   configured model is listed; `vision.image_probe` runs the pipeline's own capability
   probe (`pipeline/vlm.py`) under a **total deadline of 10 s** — a monotonic deadline
   shared by the probe's requests, not a per-request timeout, so a slow server cannot
   stack them into minutes. A hosted provider is never called from the route
   (`probed: false`): a diagnostic must not spend API calls or open connections to hosted
   APIs; the first report's stage report answers there. A hosted provider with a missing
   key is a definite `image_probe: false` ("no ANTHROPIC_API_KEY"), which needs no probe.
   Answers are cached 60 s per setting set, so a polling page does not hammer a local
   server.

   **Probe errors never carry the response body, and credentials are redacted.** The
   HTTP helpers of `pipeline/vlm.py` raise `RuntimeError(f"HTTP {e.code}")` — a server
   may echo the request's `Authorization` header in its error body, and that body used
   to reach `unavailable_reason` and then this route. On top of that, anything that
   looks like a credential (`Bearer …`, `api_key: …`, `user:pass@`, …) is redacted from
   `unavailable_reason` in `pipeline/vlm.py` and, as defense in depth, from every string
   the diagnostic serves (`pipeline/llm_diagnostic._redact`).

   The route is recorded in `contract/openapi.json` (`scripts/contract.py write`) and
   documented in `docs/api.md`; its role entry is `reader` in `api/auth/permissions.py`.

**2. The state is visible where the user already is.** A banner on the dashboard (driven
   by the diagnostic: shown while `stage3.would_run` is false) and a banner on each
   report's review page (driven by the run's own stage report: shown when stage `3` did not
   run), both naming what the result is missing — technique selection, LLM relationships,
   figure reading — with the run's reason, and both linking to the Installation page.

**3. The Installation page is `/install`**, in the sidebar for every signed-in role. It
   reads the diagnostic and shows: LLM enrichment (provider, configured/missing, model
   probe, would-run and its reasons), figure reading (provider, image probe), network
   egress for the default marking, and the qualified configuration of ADR-0100 as a block
   to copy, linking to `docs/configuration.md#qualified-for-10` — the one documented
   place, also linked from the README and `.env.example` (which deliberately does not
   ship those variables, ADR-0100 decision 4).

**4. The run's effective configuration is readable from the interface.**
   `GET /api/jobs/{id}` now also returns `run_config`: the stored run config without its
   stage report (already returned as `stages`) — the allow-listed `env`, the `manifest`
   and the `stages` availability (ADR-0094 item 13). It holds no secret by construction
   (an allow-list, never a scan of the environment), and as defense in depth the route
   drops any `env` key matching `API_KEY|TOKEN|SECRET|BASE_URL|PROXY`, whatever wrote the
   row. The review page shows it folded under "Run configuration".

## Alternatives rejected

- **Extending `GET /api/health`.** It is the one open route (the image's HEALTHCHECK and
  host monitors call it); adding install posture there would expose it pre-authentication
  and make a cheap liveness probe potentially slow (a probe can take seconds).
- **Probing hosted providers from the diagnostic.** It would spend API calls on every page
  load and send the configured key to the hosted API from a route whose only job is to
  describe the install; the first run's stage report already answers reachability there.
  Local servers are the case the qualified configuration (ADR-0100) uses, and probing
  them is cheap and egress-safe.
- **Putting the qualified variables in `.env.example`.** Rejected already by ADR-0100
  decision 4: the file would name a server that exists on one machine only.
- **An in-app panel to enter API keys.** Out of scope, deferred by `SECURITY.md` (issue
  #939's "hors périmètre"); the Installation page links to the docs instead.

## Consequences

- A fresh install reads, in less than one screen and without opening a second page, that
  Stage 3 did not run, what the bundles are therefore missing, and the exact variables to
  copy (`/install`, or the dashboard banner → the page).
- The diagnostic route is in the contract (`contract/openapi.json`) and in
  `docs/api.md`; `tests/test_auth_permissions.py` covers its role entry, and
  `tests/test_llm_diagnostic.py` covers the answer — including that no key value and no
  base URL appears in it — with the local probes monkeypatched.
- The browser journey `frontend/e2e/no-llm.spec.ts` covers the state end to end: the e2e
  stack of `scripts/check_browser_e2e.sh` runs with no key and Stage 3 disabled, i.e.
  exactly a fresh install without an LLM.
- The probe bounds (3 s model, 10 s image) mean a first page load against a slow local
  server can take a few seconds; the 60 s cache keeps repeats instant. A hung local
  server is reported as unreachable, not as a timeout of the page.
- `docs/configuration.md#qualified-for-10` is now the single "qualified configuration"
  path, linked from the README, `.env.example`, the Installation page and the diagnostic
  answer itself (`configuration_doc`).

## What would reverse it

- A decision to expose install posture pre-authentication (then the route could merge
  into `/api/health`), or an in-app key panel (SECURITY.md) that makes the docs link
  redundant.

## Limits

- The diagnostic describes the process environment of the API process; a worker container
  with a different `.env` answers for itself only through its jobs' run configs.
- "Model reachable" for a hosted provider stays `null` (not probed); only a real run
  proves it.

## Amendment (2026-12-19): the probes never follow a redirect (#1195)

`urllib.request.urlopen` follows 301/302/303/307/308 with its default
`HTTPRedirectHandler`, which recopies the request's headers — the
`Authorization: Bearer …` a local probe carries — to whatever host the
`Location` header names. The local-host check of decision 1 (`egress.is_local`)
covers only the FIRST host, so a local server answering 302 leaked the
configured API key to the redirect's target (reproduced with two loopback
servers: the target received the key).

Every request that carries a key is now opened with `pipeline.vlm._OPENER`, an
opener built without `HTTPRedirectHandler` (`build_opener` swaps a passed
subclass in for the default one): a 3xx raises `pipeline.vlm.RedirectRefused`,
the Location's host is never contacted, and `model_probe.detail` answers
`unreachable: redirect refused (HTTP <code>) — the probe never follows a
Location header`. `pipeline/llm_diagnostic._served_models` and
`pipeline/vlm._http_json` / `_http_get_json` all go through it.
`tests/test_issue_1195.py` covers the refusal for every 3xx status with local
sockets and fake key values only, and that a plain 200 still answers.

## Amendment (2026-12-23): the worker answers, the probes say why (#1442, #1443, #1444)

- **Who evaluates (#1442).** Each queue loop of role `worker` computes the diagnostic
  from its own environment and probes, and publishes it (`worker_diagnostics`,
  migration v0034, database clock) on its own thread: on its first pass, every 300 s,
  and when the API asks (`diagnostic_requests`, read at most every 2 s). In role `api`,
  `GET /api/llm/diagnostic` serves the newest answer of a running worker, with
  `evaluated_by`: the state (`current`, `stale` past 900 s, `pending`, `no_worker`),
  each running worker, and the fields on which they diverge. The API probes nothing in
  that role. Without a running worker it reports only what its own environment shows,
  never judges the SDK (its image has none), and says `no_worker`. Role `all` computes
  locally, as before. `POST /api/llm/diagnostic/refresh` (reader, 10 a minute) records
  the request.
- **Served ids and suggestions (#1443).** `model_probe` and `vision` gain `status`,
  `available_models` (at most 50 ids, 200 characters each, redacted, never a URL) and
  `suggestion` (`{variable, value}`): only when ONE served id plausibly matches the
  configured name (same name ignoring case, same part after the last `/`, a name of 4
  characters or more that is a prefix or suffix of an id, or difflib ratio 0.9 or
  more). Several candidates: no suggestion. A correction is copied by the operator, never
  applied. Ollama's `x` and `x:latest` are one name. `vision.model_source` names where
  the vision model comes from (`VISION_MODEL`, `VLLM_MODEL`, `default`). A model the
  server lists but that refuses the image (400 or 422) is `incompatible`; `ok` needs a
  passed image request on vLLM, and the `vision` capability the server announces on
  Ollama, never the listing alone. A name the server lists gets no suggestion.
- **Budgets (#1444).** `LLM_PROBE_TIMEOUT_S` (3 s) and `VISION_PROBE_TIMEOUT_S` (10 s)
  bound the WHOLE probe, within [1, 60] (`ENV_NUMBER_BOUNDS`). The probe runs on a daemon
  thread that is waited for at most its budget, so a server that trickles its answer
  ends as `timeout`; the thread stops reading at the same deadline, and at most four may
  outlive it (headers sent a byte at a time). Each probe serves the budget it ran under (`timeout_s`).
  `LLM_TIMEOUT` and `VISION_TIMEOUT_S` are unchanged. Statuses: `ok`, `not_probed`,
  `model_absent`, `empty_list`, `access_denied` (401, 403), `timeout`, `unreachable`,
  `http_error`, `redirect_refused`, `invalid_response`; for the vision probe also
  `no_backend`, `waived`, `no_model`, `incompatible`.
- **What still holds.** No key, no base URL and no report content in any answer. Every
  served string goes through `_serve`: credentials redacted, then every URL replaced by
  `<url>`. Redirects are still refused (#1195). Only local providers are probed; a
  hosted one is never called from the diagnostic.
- **The Installation page** shows who answered and when, each status in words, the served
  ids and the correction to copy; its Refresh button asks the worker for a new answer.
- **Not in this change.** The on-demand inference test (#1445).

## Amendment (2026-12-23): the inference test on demand (#1445)

- **The administrator can test both models now.** `POST /api/llm/inference-test` (admin) records a request in
  `inference_tests` (migration v0036). A queue loop of any role takes it and runs two steps on its own thread: the
  text step, then the vision step. Each step runs in a child process (spawn, daemon), which calls the real clients
  (`stage3_llm._call_llm`, `VisionBackend.read_figure`) and sends one answer back by a pipe. The parent kills a child
  that outlives the budget plus 10 s and reports `timeout`. `GET /api/llm/inference-test` serves the state and the two
  answers; it starts nothing and writes nothing. The diagnostic is unchanged.
- **What is sent.** The text step asks for a six-character code in a JSON field, under a schema, with 256 output
  tokens. The vision step draws its own code, a different one, in a PNG, and reads it with the analysis's figure
  prompt and 512 output tokens. A step is `ok` only when the code comes back: the vision step is not `ok` because its
  probe was waived (`VISION_ASSUME_CAPABLE`) and the read did not run. The codes come from a fixed alphabet without
  the characters an OCR confuses.
- **Where the text goes.** Both steps check the TLP policy before any request: the default marking through
  `text_egress`, the vision provider through `egress.decide`. A refusal is `egress_refused` and nothing is sent.
- **Nothing is kept but a status.** No URL, key, prompt or model answer reaches the database, the API or a log: a
  status, a fixed sentence, an HTTP code or a duration. The budget is `INFERENCE_TEST_TIMEOUT_S` (60 s, bounded to
  [10, 300]). A request expires when nobody takes it within a minute, or when a taken one does not finish within
  twice the budget plus 30 s; a finished one can be requested again 30 s later.
- **Limits.** The test sends one short text request and one image request per run, so it costs a real call to a
  hosted provider when an administrator asks for it. Anthropic's vision answer is not cut-checked (its truncation is
  reported as `invalid_answer`). The worker's own LLM_TIMEOUT and retry delay are fixed for the child only.
