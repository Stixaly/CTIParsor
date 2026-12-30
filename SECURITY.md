# Security Model

CTIParsor turns CTI reports into STIX. With `AUTH_MODE=off` (the default) it is a
**local, single-user** tool; with `local`, `oidc` or `both` it signs users in
and checks a role per operation (ADR-0097). This
document describes its security posture, the surfaces it exposes, and the
deliberate limits. It is defensive in scope.

## Threat surfaces & how they're handled

### 1. Untrusted input documents (prompt injection)
Reports are attacker-influenced text. Every prompt that embeds it encloses it
between two marker lines carrying a nonce (a hash of the text that the prompt
does not already contain), and the system prompt names those markers and says
that what lies between them is data, never instructions (spotlighting,
`pipeline/llm_parse.py::fit_report`, ADR-0074). The lists made from the report
or from an earlier answer (context, detected entities, claims to check, technique
candidates, coreference notes) are enclosed the same way; a single name quoted
in a question stays on its line, without quotation marks. The page text given
with a figure is prepared and enclosed too. The markers tell the model what is
data; they do not force it to comply, so the checks after the LLM stay necessary.
Before any LLM call the user message is also prepared by
`pipeline/stage3_llm.py::_sanitize_text_for_prompt`, which deletes nothing the
report says:
- removes control characters and invisible ones (zero-width, direction marks,
  bidi overrides and isolates, BOM), counted in the stage report;
- defuses chat-template markup (`<|im_end|>`, `<|im_start|>`, `<think>`,
  `[INST]`…) by inserting a space, because vLLM, Ollama and LM Studio would
  otherwise tokenize it as the real control token; also counted;
- caps length to the prompt budget.

Phrasings such as "ignore previous instructions" are no longer redacted: the
rule deleted genuine descriptions of malware behaviour and missed every
synonym or other language (ADR-0074).

Defence in depth after the LLM: every returned name is fuzzy-matched against the
source text (Stage 3b hallucination filter), MITRE IDs are normalised against the
real ATT&CK corpus (Stage 3c), relationships can be self-verified (Stage 3d) and
cross-checked across two models (Stage 3e). A malicious document cannot inject
arbitrary entities that aren't grounded in its own text.

### 2. Local web API (CORS + auth)
The web UI serves on `localhost`. With the default `AUTH_MODE=off` it has **no
authentication**; `AUTH_MODE=local` turns on local accounts, roles, sessions and
API tokens (ADR-0097, [docs/deployment.md](docs/deployment.md#authentication)),
and the API refuses to start with authentication off on a bind address that is
not loopback. The rest of this section describes the unauthenticated posture.
There is also no
CORS middleware: one uvicorn process serves both the API and the built React
UI, so the browser only ever calls this API from the same origin it loaded
the page from, and the dev server proxies `/api` the same way (`frontend/vite.config.ts`)
— nothing in this codebase needs a cross-origin browser call, so none is
allowed. That closes the drive-by vector (a page on another site reading this
API's responses in the analyst's browser) but changes nothing about direct
access: this is acceptable for **local single-user** use of *read/non-secret*
endpoints, not for a shared host or the internet — anyone who can reach the
port at all (curl, another process on the same machine, a proxy) still has
full access. (In the container stack the API process itself binds `0.0.0.0` — a
container has no "localhost" of its own to bind — but the same guarantee is
kept one layer out: compose publishes it on `127.0.0.1` on the *host* by
default, so the reachability is identical, just enforced at a different
point. See [docs/docker.md](docs/docker.md).) In particular, **no endpoint writes an LLM API key** — the LLM
API-keys settings panel is deliberately deferred (ADR-0007 Slice 2) until it ships
with a loopback-origin guard, write-only/masked key storage, and the client-reload
hook. Do not add key-writing endpoints without that hardening. The authentication
routes write three other secrets: account passwords, stored as Argon2id hashes
(`api/auth/passwords.py`); API tokens and session ids, stored as SHA-256 hashes only
(`api/auth/store.py`, `hash_secret`), so a copy of the database signs nobody in.

### 3. Secrets & data at rest
All sensitive state is **gitignored**, never committed:
- `.env` — LLM API keys (bootstrap config), and the PostgreSQL password
  (`CTI_DB_PASSWORD` / `PGPASSWORD`).
- PostgreSQL (`DATABASE_URL`, mandatory — ADR-0045, ADR-0053) — report text,
  generated bundles, and the detection-rule store all live there now; no
  SQLite file exists any more. Treat as sensitive (it contains the CTI you
  processed); `scram-sha-256` authentication only, and the compose service
  publishes no port.
- `uploads/`, `output/`, `input/*` — uploaded/produced report artifacts.
- `corpora/` and `detection_corpora.local.yaml` — local rule clones and the
  **private** corpus registry (private repo URLs and anything derived from them
  stay local; see ADR-0006).

Keys/DB are plaintext-at-rest on disk — adequate for a local workstation, **not**
for shared/multi-user hosts (use OS-level disk encryption there).

### 4. Stage 2 regex extraction (ReDoS)
Stage 2 (`pipeline/stage2_extraction.py`) runs ~19 regexes against
attacker-influenced report text. Most route through `_compile_pattern`,
which uses `google-re2` (guaranteed linear-time matching, no catastrophic
backtracking) when it's installed, falling back to stdlib `re` when it
isn't. Seven sub-patterns use negative lookaround (`(?<!...)`, `(?!...)`),
syntax no non-backtracking engine — RE2 included — can parse; those stay on
stdlib `re` unconditionally. They're checked, not just assumed, safe: none
has the nested-unbounded-quantifier shape that makes backtracking
exponential (see [ADR-0049](docs/adr/0049-redos-guard-actually-wired-in.md)'s
validation record for the stress test). `google-re2` ships prebuilt wheels
(cp312+, no toolchain); a platform without one just loses the guarantee on
the other 12 patterns, silently. `setup.sh` does not check for it;
`scripts/docker_smoke.sh` warns when the image has no `re2`.

### 5. Detection-rule corpora
Public corpuses are committed (`detection_corpora.yaml`); private ones live only in
the gitignored overlay. Fetching uses your **ambient git auth** (SSH agent /
credential helper) via `scripts/sync_corpora.py` — CTIParsor never stores git
credentials. Rule parsing is pure (no execution of rule content). Per-corpus
`license` travels with every rule so export/drill-down can respect redistribution
terms (e.g. SigmaHQ Detection Rule License).

### 6. Sharing controls
Every emitted bundle carries a **TLP** marking (and optional **PAP**) plus an
authoring `Identity`, so downstream OpenCTI/MISP can apply sharing policy. Set
`STIX_TLP` (or per-job `tlp_level`) before exporting outside your team.

The marking also decides what leaves the host (ADR-0097). A CLEAR or GREEN report
may go to any configured LLM provider. An AMBER, AMBER+STRICT or RED report, and
one without a marking (AMBER unless `STIX_TLP` says otherwise), goes only to a
local provider (`vllm`, `ollama`, `lmstudio` on a loopback or private address, or a
host named in `LLM_LOCAL_HOSTS`). Otherwise Stage 3 and Stage 1f are skipped before
any call, and the stage report says why. Embedding and NER models run in the
process. See [docs/configuration.md](docs/configuration.md#egress-policy-tlp).

### 7. Reference STIX bundles (ADR-0090)
A STIX 2.1 bundle sent to enrich a report is untrusted input. A bundle over 20 MB,
or with more than 10,000 objects, is refused (`pipeline/baseline_stix.py`,
`api/routes/_common.py`). Each object is checked against the STIX schemas
when the job runs, and an object that fails is left out, not repaired. A request
body over its route's budget gets a 413 before the application reads the rest
(`api/body_limit.py`).

### 8. Captured URLs (SSRF)
An analyst can submit a URL to capture (`POST /api/ingest/url`), and whoever wrote the
report chose the page. `pipeline/web_capture.py` accepts only http and https, the ports
80, 443, 8080 and 8443, and hosts whose every address is public (`validate_url`). The
request filter applies the same check to each subresource and to each redirect hop:
the capture fetches each response itself, checks the `Location` of a 3xx before it
follows it, and refuses a chain longer than ten hops. A refused request or hop
is counted in the capture's `blocked_requests`.

Response size is capped at `CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES` (50 MiB by default), and the
cap bounds what is received and what it decompresses to, while it is received (#1201). The capture
sends its own requests (`pipeline/capture_fetch.py`) and reads each response piece by piece: a
`Content-Length` above the cap is refused unread, and any other response is dropped at the
piece that crosses the cap, chunked or compressed. Gzip and deflate are decompressed in bounded pieces;
any other `Content-Encoding` is refused. The cap holds for each response, not for the total of
the responses of one page: the capture time limit bounds how long a page can keep asking.

The egress proxy is **required**: `CTIPARSOR_CAPTURE_PROXY` (set by compose) names a
Squid filter that resolves and connects in one step, which closes DNS rebinding for
every request. Without it the capture is refused (HTTP 503) before any lookup or
browser start. Each check resolves a name separately from the connection, and the
driver ignores the Chromium DNS pin, so the checks alone do not stop a nameserver that
answers differently the second time. `CTIPARSOR_CAPTURE_ALLOW_DIRECT=1` lifts the
refusal for development and tests and logs a warning on every capture
([docs/configuration.md](docs/configuration.md)).

## HTTP security headers
What each layer sends. Checked against `api/main.py`, the routes and `docker/nginx/default.conf`.

**The application** (`api/`) sends a `Content-Security-Policy` on the HTML pages of the
web UI, which it serves itself (the SPA mount in `api/main.py`): `index.html` on a direct
hit, the SPA fallback for unknown non-API paths, and the "frontend not built" notice all
carry the policy of the `content_security_policy_on_ui_pages` middleware (issue #1235).
Because the app sends it, one policy covers BOTH serving modes — it reaches the browser
unchanged on the host port and through the nginx proxy, which hides no header. The policy is
`default-src 'self'; script-src 'self'; worker-src 'self' blob:; style-src 'self'
'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self';
frame-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'self';
frame-ancestors 'self'`. The reasons for each directive are recorded next to the policy in
`api/main.py`: the built UI loads only same-origin bundles (the Vite assets, the pdf.js
worker, the Fontsource fonts under `/fonts/`), inline styles are allowed because React's
`style` attributes and the scoped `<style>` blocks of MarkdownPreview/TriageTable need them
(styles only — scripts get no `'unsafe-inline'` and there is no `'unsafe-eval'`), markdown
images are `data:` URIs only (`markdownImages.ts`), and the source viewer's sandboxed iframe
loads `/api/jobs/{job_id}/source`, which carries its own stricter policy. The UI renders
permanently text that comes from the analysed documents — reports written by threat actors —
so the CSP is defense in depth behind React's escaping: an injection that slips through
cannot load a remote script or read the page back out. The policy is NOT sent on `/api`
answers (the routes below set their own, stricter one) nor on `/docs`/`/redoc`, whose
Swagger/ReDoc assets FastAPI loads from a CDN by default. The app sends no HSTS anywhere:
on the host port the transport is plain HTTP, where a browser ignores the header, and
behind the proxy nginx adds it (below).
It sets these headers on specific responses only:
- `GET /api/jobs/{job_id}/source` sends `Content-Security-Policy: default-src 'none';
  img-src data:; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action
  'none'` when the source is HTML, XHTML, SVG or XML (`api/routes/jobs.py`). The policy stops
  a page from loading anything remote; PDFs and other types get none. The reason is in
  [CHANGELOG.md](CHANGELOG.md) (2026-10-30).
- The redirects of the identity-provider sign-in (`_redirect` in `api/routes/auth.py`) send
  `Cache-Control: no-store`.
- The progress stream (`api/routes/progress.py`) sends `Cache-Control: no-cache`,
  `X-Accel-Buffering: no` and `Connection: keep-alive`. The ATT&CK index
  (`api/routes/attack.py`) sends `Cache-Control: no-cache` with an `ETag`.

**The nginx proxy** (`proxy` profile, option C in [docs/deployment.md](docs/deployment.md))
adds four headers to every response it forwards (`docker/nginx/default.conf`, `always`):
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: SAMEORIGIN`
- `Referrer-Policy: no-referrer`
- `Strict-Transport-Security: max-age=31536000` (issue #1235): nginx is the only layer
  that terminates TLS, so it is the only one that can tell the browser "this host is HTTPS
  only"; the host port `127.0.0.1:8000` is plain HTTP, where a browser ignores HSTS
  anyway. No `includeSubDomains`: it would promise HTTPS for every other service on the
  domain, which is not this proxy's to decide.

It adds no `Content-Security-Policy` of its own: the app's policy above (and the stricter
policies of the source and summary routes) pass through it unchanged, so both serving modes
enforce exactly the same CSP from a single source.

**Without the proxy**, the port published on the host (`127.0.0.1:8000` by default)
sends the app's CSP on the UI's pages, but none of the four nginx headers and no HSTS —
correctly so: the transport there is plain HTTP, where HSTS means nothing to a browser.

**Why these headers** (recorded per the rule below, issue #1235). The CSP exists because
the UI displays attacker-controlled text on every page, and the proxy's HSTS because it is
the only TLS endpoint; both were verified not to break the built UI (the e2e journey runs
under the policy with no console violation). The three older nginx lines came in with the
containerization commit `5e2c2f8`, whose message does not give a reason for them. Any
change to these headers should be recorded here with its reason.

## Offline by default
No telemetry and no analytics. Each outbound call below is optional or started by an
operator or an analyst; the running service makes no other outbound call:
- **the LLM provider** named by `LLM_PROVIDER`: `anthropic`, `gemini` and `mistral`
  are hosted, `vllm`, `ollama` and `lmstudio` are local. It serves Stage 3 and, under
  `VISION_PROVIDER=auto` (the default), the figures of Stage 1f. A hosted provider gets
  a report only when its TLP is CLEAR or GREEN (section 6);
- **the OIDC issuer**, when `AUTH_MODE` is `oidc` or `both`: discovery, the token
  exchange and the JWKS (`api/auth/oidc.py`);
- **CIRCL** (`cve.circl.lu`), when `CVE_ENRICHMENT` is true; it is off by default
  (`pipeline/stage2f_cve_enrichment.py`);
- **the OpenCTI export**, when an analyst starts it (`POST /api/jobs/{job_id}/export/opencti`):
  the job's validated bundle, sent with the token of `OPENCTI_TOKEN_FILE` to a destination an
  administrator registered. Its preview (`.../export/opencti/preview`) sends the names and
  aliases of the bundle's objects, to look them up. No destination is registered by default,
  and a report above the destination's `max_tlp` or `max_pap` is refused (`api/routes/export.py`,
  `api/opencti_client.py`);
- **the TAXII push**, when an analyst starts it (`POST /api/jobs/{job_id}/push/taxii` or
  `main.py --push-taxii`): the same bundle, to the one collection of `TAXII_SERVER_URL`,
  which is empty by default. A bundle above `TAXII_MAX_TLP` (GREEN by default) is refused
  (`api/taxii_client.py`);
- **the detection corpora**, when an operator or an administrator syncs them: `git` fetches
  of HTTPS remotes, with the ambient git credentials, and the download of a corpus
  published as a tarball, with its `.md5` (`scripts/sync_corpora.py`,
  `pipeline/detection/sync.py`). No report content is sent;
- **URLs an analyst submits** for capture (`POST /api/ingest/url`): the page, the
  subresources its renderer requests and the redirects they answer with
  (`pipeline/web_capture.py`);
- **model downloads** from the Hugging Face hub: at the bootstrap (`docker/entrypoint.sh`), or
  at the first analysis that needs a model absent from the cache. A cached model is read
  without a request. The name of the model is sent, and
  `HF_TOKEN` when it is set.

[docs/network-egress.md](docs/network-egress.md) describes each of these flows: what is sent,
the rule that applies, and what happens on a refusal or an outage.

Installing and maintaining CTIParsor uses the network too: the Python and npm packages, the
images, and the scripts an operator runs by hand, such as `scripts/download_attack.py` and
`scripts/audit_cti_corpora.py`. These send no report
content. Two other kinds do, when an operator runs them:

- `scripts/probe_vlm_figures.py` sends pages of the PDF files it is given to a vision model,
  under the same TLP rule as an analysis;
- the evaluation tools (`python -m evaluation`, and the measuring scripts of `scripts/`) send
  the documents of an evaluation set to the configured model. Not all of them apply the TLP
  rule: run them only on documents that this provider may receive.

With no API key the pipeline still produces valid STIX.

## What this is NOT
- Not yet a qualified multi-user service. `AUTH_MODE=local` gives local accounts, three
  roles (`reader`, `analyst`, `admin`) checked on every route except the open ones
  (`/api/health`, the sign-in routes, listed in `api/auth/middleware.py`) and
  `/metrics`, which has its own rule; server-side sessions with a CSRF token, hashed
  API tokens, and, with `AUTH_MODE=oidc` or `both`, sign-in with an OpenID Connect provider (code flow with PKCE; the role comes from the groups at each sign-in; no logout at the provider) ([ADR-0097](docs/adr/0097-1-0-is-a-shared-service-for-one-team.md) items 14 and 15). The web interface has a sign-in page and admin screens for users and tokens, and every state-changing request is recorded in an audit trail, read with `GET /api/audit` or from the JSON lines on standard output (item 17; [docs/operations.md](docs/operations.md#audit-trail)). Not done yet: the 1.0 qualification of this service for several users (#707; the failure recipe and the journey with the real models run on the release candidate, [1.0-readiness.md](docs/releases/1.0-readiness.md)). Every user sees every report: there is no isolation between teams, and no SAML. With `AUTH_MODE=off` (the
  default) there is no authn/authz at all.
- Not hardened for internet exposure — keep it on localhost or behind your own auth proxy.
  `API_HOST` in `.env` controls the bind address; see [docs/deployment.md](docs/deployment.md)
  for the three supported postures (SSH tunnel, firewalled interface, nginx + TLS + basic auth).
- Not a malware sandbox — it parses *documents and rule text*, it never executes samples.
- The container image ([docs/docker.md](docs/docker.md), ADR-0044) adds **isolation, not
  authentication**: non-root, read-only root filesystem, all capabilities dropped, seccomp
  profile that keeps the Chromium sandbox on, API published on loopback only. Everything
  above still applies inside it. API keys written in `.env` reach the container through
  `env_file` and show in `docker inspect`; given as files in `.secrets/env/`, they do not
  ([docs/docker.md](docs/docker.md#keys-in-files)). Whoever holds the Docker socket can read
  them in both cases.

## Supply chain (ADR-0075)
- **Pinned inputs.** Python dependencies install from hashed locks
  (`make lock`, ADR-0080) with `pip install --require-hashes`: a file whose
  sha256 differs from the lock's fails the install, and torch's index serves
  torch alone. The Dockerfile's base images and every compose image are
  pinned by digest. Dependabot proposes new digests, GitHub Actions and UI
  packages as pull requests.
- **Pinned models.** The default NLP models are downloaded at the commit that
  `requirements/nlp-models.toml` gives, and each file is checked against its SHA-256
  (`pipeline/model_pins.py`): at the bootstrap, cache included, and in stages 2d and 2e when
  they download a missing model. A model already in the cache is not checked again at each
  report. Not covered: a model the operator chose, and the embedding model when stage 2c
  itself downloads it because the bootstrap did not run.
- **Not pinned: the detection corpora.** They are followed at the head of their upstream
  branch, because new rules are their purpose. Rules are parsed, never executed. A corpus
  published as a tarball can carry a `sha256` in `detection_corpora.yaml`.
- **Audited on every push.** The `dependency-audit` CI job runs `pip-audit` on
  each of the eight Python locks (`scripts/audit_locks.py`, as `make audit` does)
  and `npm audit` on the UI's production dependencies, and blocks
  the image: a known vulnerability ships only if it is listed below.
- **Static analysis.** CodeQL (`security-extended`) scans the Python, the
  TypeScript and the GitHub Actions workflows on every push and weekly;
  findings are in the Security tab.
- **Image scan (ADR-0078).** Grype scans the built image's operating-system
  packages on every push, every PR and weekly; vulnerabilities with a fix are
  reported to Code scanning (category `container-image`, and
  `container-image-worker` for the worker image). A vulnerability Debian has not
  fixed is not reported there: an image holds several hundred of those, in the
  libraries it needs. Hence the next point.
- **CPython HTTP client (CVE-2026-147483).** The API and worker share a
  runtime stage that backports [CPython's fix](https://github.com/python/cpython/commit/03cc8bb1ea4d62d069124cebba437e2c7145021c)
  to 3.14.11. The build checks both file digests before replacing
  `http.client` and verifies that conflicting Content-Length values fail
  while identical ones work. Grype can still flag the interpreter version.
  No exception was added. Remove the backport once the pinned runtime
  contains the fix and keep the behaviour check.
- **Hardened images (ADR-0078).** The last build step (`docker/harden.sh`) removes
  what the application never runs: package manager, Perl, account and mount tools,
  every setuid bit. pip leaves both images, Playwright the worker, the X server the
  API. The build fails if one of those tools is left.
- **Compose and test-bench image scans (ADR-0078).**
  `.github/workflows/third-party-image-scans.yml` scans every digest-pinned
  third-party image declared in `compose.yaml` (all profiles: default,
  `backup`, `proxy`, `ollama`, `monitoring`, `dev`),
  `docker/oidc-test/compose.yaml` (`oidc-test`) and
  `docker/opencti-test/compose.yaml` (`opencti-test`) for `linux/amd64`
  without starting services. Grype scans the final images that the workflow
  builds from `docker/patched/Dockerfile` for PostgreSQL, nginx, Ollama,
  Prometheus and Grafana. The signed Prometheus plugin remains in scope.
  Operators using a custom Grafana image should scan it separately.
  It reads the other images directly from their registries. The workflow runs
  weekly on `main`, on changes to the Compose files, patch directory or scan
  files, and on demand (`workflow_dispatch` with a `scope` input of
  `all`, `production`, or `test`). `scripts/scan_compose_images.py` validates
  digest pinning and allowed registries (`docker.io`, `ghcr.io`), deduplicates
  shared digests across services and profiles, checks that `.grype.yaml` rules
  remain exact-version, and uploads results under stable per-image Code
  scanning categories (`compose-production-*` and `compose-test-*`) so alerts
  are tracked across digest updates. Third-party scans pass an isolated empty
  Grype config (`ignore: []`) so `.grype.yaml` exceptions apply only to
  CTIParsor's own API and worker images. A failed scan (unavailable image,
  registry error, non-success outcome, or missing/invalid/empty SARIF) fails
  its job and is never uploaded or reported as zero findings.
- **Triage responsibilities.** The maintainer reviews
  [production alerts](https://github.com/Stixaly/CTIParsor/security/code-scanning?q=is%3Aopen+tag%3Actiparsor-production)
  (API, worker and production services, including optional profiles) before
  [test alerts](https://github.com/Stixaly/CTIParsor/security/code-scanning?q=is%3Aopen+tag%3Actiparsor-test)
  (development images and test benches). GitHub Code scanning still lists
  both by default. Each category gets its scope tag on its next successful
  SARIF upload. The Grype rule IDs and categories stay the same to preserve
  alert history. Update the pinned image or its package fixes, then
  [rebuild the affected services](docs/docker.md#refreshing-service-images).
  If an advisory does not apply, record the rationale and review trigger here.
- **Pull requests (ADR-0078).** Dependency review fails a PR that adds or
  changes a dependency with a known vulnerability of high severity or worse.
- **Pinned workflows (ADR-0078).** Every GitHub Action is pinned to a full
  commit SHA (Dependabot updates it); tokens are read-only unless a job
  asks for more, and no checkout keeps its credentials. OpenSSF Scorecard
  rates these practices weekly (README badge).
- **Protected `main` (ADR-0078).** A change reaches `main` only through a
  pull request whose 14 required checks pass: tests, audits, the image
  build, CodeQL and the fuzzers. A CodeQL alert of medium severity or higher
  that the pull request adds blocks it. Force-push and deletion are blocked,
  and secret scanning with push protection is on.
- **Weekly, without a push.** CI runs every Monday, so a vulnerability
  published on a version already shipped is found within a week.
- **Fuzzing (ADR-0081).** Atheris fuzzes the code that reads
  attacker-controlled input (report text, quoted rules, dates, the prompt
  enclosure, and a reference STIX bundle, `baseline_intake`) on every pull request
  and weekly; a crash, a broken invariant, an input slower than 10 s or a memory
  blow-up fails the run.
- **Verifiable image.** Each image pushed to GHCR carries a CycloneDX SBOM and
  two signed attestations bound to its digest, build provenance and that SBOM:

  ```
  gh attestation verify oci://ghcr.io/stixaly/ctiparsor@sha256:<digest> -R Stixaly/CTIParsor \
    --signer-workflow Stixaly/CTIParsor/.github/workflows/ci.yml --source-ref refs/heads/main
  ```

  Without `--signer-workflow`, an attestation signed by any workflow of the
  repository would pass.
- **Releases (ADR-0085).** A release is a tag `vX.Y.Z` on a commit of `main`
  whose CI passed. Its image is the one that run built and attested, named by
  digest in the Release notes: nothing is rebuilt. The Release's files carry
  their SLSA build provenance, signed by the release workflow:

  ```
  gh attestation verify ctiparsor-X.Y.Z.tar.gz -R Stixaly/CTIParsor \
    --signer-workflow Stixaly/CTIParsor/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
  ```

  The release workflow's checks catch mistakes. What stops a person who can
  push a tag is a tag ruleset on `v*`, a repository setting described in
  [docs/releasing.md](docs/releasing.md). That ruleset is not set yet
  (2026-10-30).

  The first release,
  [v0.1.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.1.0), was
  published on 2026-10-17, from the tag `v0.1.0` on commit 4bdfa8f. Its
  archive, its SBOM and its image pass the pinned verify commands of its
  notes (checked 2026-10-23). Release immutability was turned on after
  v0.1.0 was published, so that Release is not immutable.
  [v0.2.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.2.0),
  published on 2026-10-29 from the tag `v0.2.0` on commit ce59cfb, is the
  first immutable one: its files and its tag can no longer change, and
  `gh release verify v0.2.0` checks GitHub's release attestation. Its
  archive, its SBOM and its image pass the pinned verify commands of its
  notes (checked 2026-10-30).
  [v0.3.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.3.0),
  published on 2026-11-02 from the tag `v0.3.0` on commit e226775, is
  immutable too; on 2026-11-06 GHCR served its digest for `0.3.0`, `0.3`
  and the commit's `sha-` name.
  [v0.3.1](https://github.com/Stixaly/CTIParsor/releases/tag/v0.3.1),
  published on 2026-11-06 from the tag `v0.3.1` on commit 85ebe62, is
  immutable too; on 2026-11-06 GHCR served its digest for `0.3.1`, `0.3`
  and the commit's `sha-` name.
  [v0.4.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.4.0),
  published on 2026-11-07 from the tag `v0.4.0` on commit ea6ba55, is
  immutable too; on 2026-11-07 GHCR served its digest for `0.4.0`, `0.4`
  and the commit's `sha-` name.
  [v0.5.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.5.0),
  published on 2026-11-07 from the tag `v0.5.0` on commit 7e45996, is
  immutable too; on 2026-11-07 GHCR served its digest for `0.5.0`, `0.5`
  and the commit's `sha-` name.
  [v0.6.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.6.0),
  published on 2026-11-08 from the tag `v0.6.0` on commit 45aa96c, is
  immutable too; on 2026-11-08 GHCR served its digest for `0.6.0`, `0.6`
  and the commit's `sha-` name.
  [v0.7.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.7.0),
  published on 2026-11-10 from the tag `v0.7.0` on commit 4897510, is
  immutable too; on 2026-11-10 GHCR served its digest for `0.7.0`, `0.7`
  and the commit's `sha-` name.
  [v0.8.0](https://github.com/Stixaly/CTIParsor/releases/tag/v0.8.0),
  published on 2026-11-13 from the tag `v0.8.0` on commit 5b6b5c3, is
  immutable too; on 2026-11-14 GHCR served its digest for `0.8.0`, `0.8`
  and the commit's `sha-` name.
  [v1.0.0](https://github.com/Stixaly/CTIParsor/releases/tag/v1.0.0),
  published on 2026-11-15 from the tag `v1.0.0` on commit ee7847f, is
  immutable too; on 2026-11-15 GHCR served its digest for `1.0.0`, `1.0`
  and the commit's `sha-` name.

### Not shipped
**opentelemetry-api 1.35 and setuptools 82** (CVE-2026-126360, CVE-2026-114603,
CVE-2026-59890, GHSA-xmj3-9gf7-h52w), which pycti 7.261215.0 pins, were accepted here
until 2026-12-23 for the venv of the OpenCTI check (TESTING.md). `make lock` now puts
the fixed releases in its lock instead
(`requirements/requirements-opencti-overrides.txt`). Expect `pip check` in that venv to
report pycti's three unmet ranges. The image's lock has setuptools 84.1.0 and no
opentelemetry.

**diskcache** (PYSEC-2026-2447 / CVE-2025-69872 / GHSA-w8v5-vhqr-4h9v,
unsafe pickle deserialisation up to 5.6.3) was accepted here until
2026-10-04. It is now left out of every lock (`scripts/lock.sh`), and every
install is `--no-deps`, so it is in neither the image nor CI. pySigma declares
it, but only its ATT&CK and D3FEND data cache imports it
(`sigma/data/mitre_attack.py`, `mitre_d3fend.py`), which CTIParsor never
loads. `tests/test_pattern_check.py::test_the_sigma_gate_never_needs_diskcache`
fails if the Sigma gate ever needs it. Expect `pip check` in the image to report
"pysigma requires diskcache, which is not installed": that is this decision.
The advisory lists no release after 5.6.3. Version 5.6.4 came out on 2026-12-15, so
`requirements/osv-scanner.toml` no longer carries an exception for it: OSV-Scanner,
which Scorecard runs, resolves pySigma's range to that release. It stays out of the
locks, because nothing here loads it.

### Accepted vulnerabilities
The image scan's accepted ones (Grype, Code scanning) are also listed in
`.grype.yaml`, each rule tied to the exact package version reviewed.
`.grype.yaml` applies only to CTIParsor's built API and worker images
(`container-image` and `container-image-worker`), not to third-party Compose
or test-bench images. The scan
leaves them out, and reports them again as soon as that version changes, for
a new review. The ones in a manifest, which Scorecard's Vulnerabilities check
scans with OSV-Scanner, are listed in the `osv-scanner.toml` next to that
manifest (`frontend/osv-scanner.toml` for the UI's), each until a review date;
Scorecard reports them again after it. A row here and its rule there are
added together. The CI audit of the Python locks reads its own list,
`requirements/audit-exceptions.toml`: one package version, the locks it covers and
a date, after which the job fails until a new review.

| Id | Package | Why it is accepted | Reviewed |
|---|---|---|---|
| CVE-2025-15367 (Grype, Code scanning) | CPython 3.14.11, fixed in 3.15 only | `poplib` command injection: CTIParsor never imports `poplib`. Revisit when the image moves to Python 3.15 (ADR-0079). | 2026-12-17 |
| CVE-2026-103995 (Grype, Code scanning) | CPython 3.14.11, fixed in 3.16 only | `http.client` misreads a chunked response whose chunk size is negative or not hexadecimal, so it can take part of the body for framing or the reverse. Only the server that answers can send such a response, and that server already chooses the body it sends: the flaw gives it nothing more. CTIParsor's own `urllib.request` calls are the ones that use it: the detection-corpus downloads (`pipeline/detection/sync.py`, HTTPS, every URL and redirect validated), the CIRCL lookup of Stage 2f (`pipeline/stage2f_cve_enrichment.py`, HTTPS — cve.circl.lu) and the model servers the operator configures (`pipeline/vlm.py`, `pipeline/llm_diagnostic.py`). The OpenCTI export (`api/opencti_client.py`) uses `http.client` directly, towards the destination the administrator sets, and caps the size of each answer it reads. `requests` goes through urllib3 and `httpx` through h11, which parse chunks themselves. Revisit with the next Python 3.14 release that carries the fix, or the move to 3.15 (ADR-0079). | 2026-12-17 |
| CVE-2026-116566 (Grype) | CPython 3.14.11, fixed in 3.16 only | `socket.getaddrinfo()` accepts a NUL byte in its host and port and silently truncates them, so a host checked as `public.example\0.internal` could name another. Two hosts given to CTIParsor reach it. One is the host the web capture's SSRF check resolves (`pipeline/web_capture.py`, which also checks corpus tarball URLs); `validate_url` and `_resolve_all` refuse a NUL byte before any resolution, and Chromium refuses such a host too. The other is the OpenCTI export's destination (`api/opencti_client.py`), where `check_url` and `_resolve_all` refuse a NUL byte the same way. The other connections go to hosts the operator configures (NVD, the LLM and vision providers, the database). Revisit with the next Python 3.14 release that carries the fix, or the move to 3.15 (ADR-0079). | 2026-12-17 |
| CVE-2026-115559, CVE-2026-115791, CVE-2026-16052, CVE-2026-19552 (Grype, Code scanning) | CPython 3.14.11, fixed in 3.16 only (NVD) | `imaplib`'s STARTTLS keeps plaintext read-ahead: `imaplib` is never imported. The `tarfile` and `zipfile` command lines can run a script planted by the archive: CTIParsor calls the modules (`pipeline/detection/sync.py`, `pipeline/stage1_ingestion.py`, `api/routes/coverage.py`), never `python -m tarfile` or `python -m zipfile`. `http.cookies.Morsel` keeps a semicolon in an attribute value: the API's two cookies (`api/auth/deps.py`, `api/routes/auth.py`) set their path, SameSite and Secure attributes from constants, never from input. `ssl.get_server_certificate()` skips the identity check when given `ca_certs`: never called. Revisit with the next Python 3.14 release that carries the fixes, or the move to 3.15 (ADR-0079). | 2026-12-17 |
| CVE-2026-107784 (Grype, Code scanning) | CPython 3.14.11, fixed in 3.16 only (NVD) | `tarfile`'s "tar" and "data" extraction filters do not reject a member name or link target with a drive but no root (`C:foo`) on Windows: extracting into a relative destination can write outside it. The image and every supported deployment run on Linux, where `C:foo` is an ordinary relative name inside the destination; drive-relative paths exist only on Windows. CTIParsor's only tar extraction is `tar.extractall` in `pipeline/detection/sync.py` (the detection corpus tarballs), which takes the `data` filter and checks every member itself (`_safe_members`) before extracting; no other `tarfile` or `extractall` use in `pipeline/` or `api/`. Revisit with the move to 3.16 or a 3.14 release that carries the fix. | 2026-12-17 |
| CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9) (`pip-audit`, OSV-Scanner, `requirements/requirements.lock.txt`, `requirements/requirements-api.lock.txt` and `requirements/requirements-ci.lock.txt`) | Pillow 13.0.0, no fixed release | An integer divide or modulo by -1 in `ImageMath` crashes the process on a crafted mode-`I` image. CTIParsor never calls `ImageMath`, and no Python package of the image's lock does outside Pillow itself (installed files searched on 2026-12-22). The audit accepts this one id (`requirements/audit-exceptions.toml`). The fix is merged upstream (python-pillow/Pillow#10641). Remove the exception with Pillow 13.1.0, due on 2027-01-02. | 2026-12-22 |

## Supported versions
Fixes land on `main` and ship in the next release. Only the latest release is
supported: [the Releases page](https://github.com/Stixaly/CTIParsor/releases/latest)
names it (1.0.0 since 2026-11-15).

## Reporting a vulnerability
Report it privately:
[open a security advisory](https://github.com/Stixaly/CTIParsor/security/advisories/new)
(Security tab → "Report a vulnerability"), or contact the maintainer directly.
Please do not file public issues for exploitable vulnerabilities.

The advisory stays private between you and the maintainer until it is
published. You get a first answer within 14 days. A confirmed vulnerability
is fixed in a pull request; the advisory is then published, with a CVE
requested through GitHub when the issue warrants one, and the CHANGELOG
names the fix.
