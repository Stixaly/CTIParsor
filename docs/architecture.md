# Deployment architecture

How CTIParsor runs after ADR-0044, ADR-0045, ADR-0046 and ADR-0053
(September 2026): what the processes are, where the data lives, how a report
travels from upload to bundle, and which of it applies to a plain host
install versus the container stack. Those ADRs hold the measurements and the
alternatives that were rejected; this page is the map.

## 1. The two shapes it runs in

The same code runs in two shapes, chosen by environment variables, with no
code path that exists only for containers. **Only the container stack is
supported** (ADR-0054): `setup.sh` no longer installs anything on the host, and
the host column below describes a legacy install, kept because the code still
honours its settings and [docs/upgrading.md](upgrading.md) moves such an
install's data onto the container stack.

| | Host install — legacy (`python run_api.py`) | Container stack (`docker compose up -d`) |
|---|---|---|
| Processes | one: the API, with the pipeline loop in a background thread | four always on: `app`, `worker` (×N), `postgres`, `capture-proxy`, plus optional `proxy` and `ollama` |
| Job store (reports) | PostgreSQL (`DATABASE_URL`, mandatory — ADR-0053) | PostgreSQL 18, service `postgres` |
| Rule store (detection corpus) | the same PostgreSQL database (ADR-0053) | the same `postgres` service |
| Who runs the pipeline | the API process (`CTIPARSOR_ROLE=all`) | the `worker` containers (`CTIPARSOR_ROLE=worker`); the API only queues (`api`) |
| Exposure | loopback by default (`API_HOST`); a bind beyond loopback is refused at start unless `AUTH_MODE` is `local`, `oidc` or `both` | loopback by default (`CTI_BIND`), with the same start check; `proxy` profile for TLS + password |

On a legacy host install the four-process split was opt-in: running
`python -m api.queue_loop` as a service gave the same split without
containers. `DATABASE_URL` itself is not opt-in on either side
any more — CTIParsor has no SQLite fallback (ADR-0053), so a host install
needs a reachable PostgreSQL server just as the container stack does; the
lightest way to get one for a single-analyst host install is `docker compose
up -d postgres` from this repo without starting anything else.

## 2. The pieces

```mermaid
flowchart LR
    subgraph frontend [network frontend - has egress]
        proxy["proxy (profile)\nnginx\nTLS + htpasswd :8443"]
        app["app\nCTIPARSOR_ROLE=api\nFastAPI + React UI :8000\nauth gate (AUTH_MODE)"]
        worker["worker x N\nCTIPARSOR_ROLE=worker\nqueue loop + pipeline subprocess"]
        bootstrap["bootstrap (profile)\none-shot: models, corpora, rule store"]
        capproxy["capture-proxy\nSquid egress filter :3128\nfor URL capture"]
    end
    subgraph backend [network backend - internal, no route out]
        pg[("postgres :5432\njob store + rule store")]
    end
    subgraph llm [network llm]
        ollama["ollama (profile)\nlocal LLM :11434"]
    end
    analyst((analyst)) -->|https| proxy --> app
    analyst -.->|http, loopback only| app
    app --> pg
    worker --> pg
    bootstrap --> pg
    app -->|finalize, Stage 4c| ollama
    worker --> ollama
    hostllm["LLM on the host\nLM Studio, vLLM, Ollama"]
    app -.->|host.docker.internal| hostllm
    worker -.->|host.docker.internal| hostllm
    worker -->|LLM APIs, HuggingFace, CVE| internet((internet))
    app -->|corpus sync, and on finalize LLM, CVE| internet
    bootstrap -->|HuggingFace, corpora| internet
    app -->|URL capture| capproxy -->|public addresses only| internet
    state[("volume cti-state\nuploads, output, db-identity.json")]
    cache[("volume cti-cache\nHF models, corpora")]
    pgdata[("volume pg-data-18")]
    app --- state
    app --- cache
    worker --- state
    worker --- cache
    bootstrap --- state
    bootstrap --- cache
    pg --- pgdata
```

| Piece | Image | What it does | Owns |
|---|---|---|---|
| `app` | `ctiparsor` (this repo's `Dockerfile`) | serves the API and the built web UI on one port; accepts uploads, pasted text and URLs; queues them; serves progress (SSE), review, coverage, export; runs the corpus rebuild from the Settings page | nothing persistent of its own |
| `worker` | same image, `command: worker` | claims queued reports (in an isolated subprocess, models loaded there) and pending `rebuild_jobs` (in a worker thread) via `FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY`; writes entities, relationships, the bundle and progress events | its lease on the jobs and rebuilds it runs |
| `postgres` | `postgres:18-alpine` | **both stores**: the job store (`jobs`, `rebuild_jobs`, `worker_heartbeats`, `entities`, `relationships`, `review_decisions`, `progress_events`, `relationship_policy`, `model_thresholds`, `entity_overrides`, `report_figures`, `figure_reads`, `cve_cache`) and, since ADR-0053, the detection-rule corpus (`detection_rules`, `rule_bytes`, `rule_techniques`, `rule_atoms`, `rule_related`, `rule_text`) | volume `pg-data-18` |
| `cti-state` volume | — | `uploads/`, `output/`, `db-identity.json` (the PostgreSQL cluster each database was last seen on, ADR-0077), the private corpus overlay, and an empty `backups/` the entrypoint creates; the `backup` service writes its archives to `BACKUP_TARGET`, not here — no database file lives here any more | back it up with `pg-data-18`, at the same moment ([docker.md](docker.md#data-and-backups)) |
| `cti-cache` volume | — | 2.6 GB of HuggingFace models, 0.2 GB of corpus clones | rebuildable with `bootstrap` |
| `capture-proxy` | `ubuntu/squid` | forces the URL capture's traffic (Chromium's and the request filter's fetches) through an egress filter that refuses private, loopback and link-local destinations, closing the DNS-rebinding gap Python's own URL checks leave (`docker/squid/squid.conf`) | nothing persistent |
| `proxy` (profile) | `nginx` (slim) | TLS termination and HTTP basic auth, the only thing meant to be published on a network | certs and htpasswd you provide |
| `ollama` (profile) | `ollama/ollama` | a local LLM for Stage 3 and Stage 1f, reachable only from `app` and `worker`; runs as uid 1001, after the one-shot `ollama-init` | volume `ollama-models` |
| `bootstrap` (profile) | same image, `command: bootstrap` | one shot: creates the schema, downloads the models, clones the corpora, builds the rule store | — |
| `backup` (profile `backup`) | `postgres:18-alpine`, the image `postgres` uses | a daily `pg_dump` of the database and a tar of `cti-state`, into `BACKUP_TARGET` (default `./backups`), keeping the newest `BACKUP_KEEP` (7) pairs at `BACKUP_TIME` (02:30 UTC); writes a status file read by `/metrics` | the archives in `BACKUP_TARGET` |

### What each container runs, and the code in it

All of the project's code ships in **one image**, built from this
repository's `Dockerfile`:

- **The Python application:**
  - `api/`: FastAPI, the queue, the worker supervisor, the migrations;
  - `pipeline/`: every stage, with its data files;
  - `models/`: Pydantic schemas, not ML models;
  - `scripts/`, `evaluation/` and `fuzz/`;
  - `main.py` (the batch CLI) and `run_api.py`.
- **The web UI**, built in the `ui` stage (`frontend/dist`).
- **The container's own scripts:** `docker/entrypoint.sh`, which provides the
  commands below, and `docker/warm_models.py`.
- **A Python 3.14 virtualenv**, installed by hash from `requirements/requirements.lock.txt`:
  CPU-only torch, transformers, GLiNER, sentence-transformers, pySigma,
  yara-python and the rest.
- **System tools:**
  - Chromium, through Playwright (left out with `CTI_INSTALL_CAPTURE=false`);
  - Tesseract, Poppler, git and tini.

It carries no model (they go to the `cti-cache` volume), no report and no
secret (`.dockerignore`).

| Container | Image | What runs in it | Listens on |
|---|---|---|---|
| `app` | the application image, command `serve` | `run_api.py`: the API (`api/main.py`, `api/routes/`) and the built UI; URL capture in Chromium (`pipeline/web_capture.py`), in a process of its own that is killed after 45 s (`api/capture_process.py`); the corpus sync and the rule-store rebuild from the Settings page (`pipeline/detection/`); async finalize (`POST /api/jobs/{id}/finalize`) enqueues into `rebuild_jobs` and emits `pg_notify`, while `sync=1` or on-demand exports (`GET /bundle?mode=...`) run Stages 4–5 in-process (`api/worker.py::re_run_final_stages`) using one snapshot and conditional publication (ADR-0086). It loads no model (`CTIPARSOR_ROLE=api`). | 8000/tcp, HTTP |
| `worker` | the application image, command `worker` | `api/queue_loop.py` listens on PostgreSQL `LISTEN/NOTIFY` (with `WORKER_POLL_S` fallback) and claims queued reports (`FOR UPDATE SKIP LOCKED`) and pending `rebuild_jobs`. Each report runs in its own subprocess with models loaded (`api/worker.py`, `pipeline/orchestrator.py`); each rebuild runs Stages 4–5 in a worker thread. | nothing |
| `bootstrap` | the application image, command `bootstrap` | Runs once: the schema (`api.db.init_db`), the models (`docker/warm_models.py`), the corpora (`scripts/sync_corpora.py`), the rule store (`scripts/build_detection_index.py`) and the stage report (`scripts/check_stages.py`). | nothing |
| `postgres` | `postgres:18-alpine`, upstream | PostgreSQL. No project code: the other containers apply the schema (`api/migrations/`, ADR-0077). | 5432/tcp, `backend` only |
| `capture-proxy` | `ubuntu/squid`, upstream | Squid, configured by `docker/squid/squid.conf` (mounted read-only): public addresses only, ports 80, 443, 8080 and 8443, no cache. | 3128/tcp, `frontend` |
| `proxy` (profile) | `nginx` (slim), upstream | nginx, configured by `docker/nginx/default.conf`: TLS 1.2 and 1.3, basic auth, uploads up to 72 MB (a 50 MB report and a 20 MB STIX baseline), a reverse proxy to `app:8000`. | 8443/tcp, HTTPS |
| `ollama` (profile) | `ollama/ollama`, upstream | A local LLM. No project code. | 11434/tcp, `llm` |
| `dev` (profile) | the `Dockerfile`'s `dev` stage, never published | The application image plus CI's tools, with the checkout bind-mounted over `/app`: tests, lint, type check, `cli`. | nothing |
| `frontend-dev` (profile) | `node:26-trixie-slim`, upstream | The Vite dev server over the bind-mounted `frontend/`, with the API proxied to `app:8000`. | 5173/tcp, host loopback |

`compose.yaml` pins the upstream images by digest, and Dependabot proposes
new ones.

**Why only one image is published.** `app`, `worker` and `bootstrap` are
the same image, started with a different command (ADR-0044).
`ghcr.io/stixaly/ctiparsor` is the worker as much as the API, and
`CTI_IMAGE` sets it for all three ([docs/docker.md](docker.md)).

One image means the API and the workers always run the same version of the
code. They must:

- both apply the schema migrations at start, and refuse a database newer
  than their code (ADR-0077);
- they read and write the same job rows.

The other services run upstream images, configured by files mounted from
`docker/`. There is nothing of ours to publish for them.

### Who talks to whom

| From | To | Network | Protocol, port | What for |
|---|---|---|---|---|
| the analyst's browser | `app` | published on `CTI_BIND:CTI_PORT` (`127.0.0.1:8000`) | HTTP | the UI, the API, progress (SSE) |
| the analyst's browser | `proxy` | published on `CTI_TLS_BIND:CTI_TLS_PORT` (`127.0.0.1:8443`) | HTTPS, basic auth | the same, from other machines once `CTI_TLS_BIND` names an address of the host |
| `proxy` | `app` | `frontend` | HTTP, 8000 | the reverse proxy |
| `app`, `worker`, `bootstrap`, `dev` | `postgres` | `backend` | PostgreSQL, 5432, `scram-sha-256` | both stores, and the queue itself (there is no broker) |
| `app` (Chromium) | `capture-proxy` | `frontend` | HTTP proxy, 3128 (`CONNECT` for HTTPS) | URL capture only |
| `worker`, `app` (finalize), `dev` | `ollama` | `llm` | HTTP, 11434 | the LLM, when `LLM_PROVIDER=ollama` |
| `worker`, `app` (finalize), `dev` | the host | `host.docker.internal` | HTTP | an LLM on the host: LM Studio, vLLM or Ollama |
| `frontend-dev` | `app` | `frontend` | HTTP, 8000 | the dev server's API proxy |

`app` and `worker` never call each other. They meet in the job store and on
the `cti-state` volume: the upload goes in, the bundle comes out. Nothing
outside the host reaches `postgres`: it publishes no port.

### What leaves the host

| Destination | From | When | Turned off by |
|---|---|---|---|
| the LLM provider: `api.anthropic.com`, `generativelanguage.googleapis.com` or `api.mistral.ai` | `worker`: Stage 3 and the stages that call the LLM (3d, 3e, 3f, 3doc, 4c). `app`: Stage 4c on finalize, when the relationship policy enables long-distance links. | every report whose TLP lets it go to a hosted provider (CLEAR or GREEN; the default `STIX_TLP=amber` does not, `pipeline/egress.py`) | a self-hosted provider: `LLM_PROVIDER=ollama`, `lmstudio` or `vllm` |
| the vision provider: the text's provider under `VISION_PROVIDER=auto` (the default), or the one `VISION_PROVIDER` names | `worker`: Stage 1f | a PDF's figures, up to 40 crops per report; not under `auto` when Stage 3 is disabled for the run. The transcriptions join the report text, so they also reach `CONSENSUS_PROVIDER` through Stage 3e's text when 3e runs | `VISION_PROVIDER=none` or `PIPELINE_DISABLED_STAGES=1f` |
| the OIDC issuer (`OIDC_ISSUER_URL`): discovery, token exchange, JWKS | `app`, at sign-in (`api/auth/oidc.py`) | when `AUTH_MODE` is `oidc` or `both`, at each sign-in; the discovery document and the JWKS are cached for an hour | `AUTH_MODE=off` or `local` |
| `huggingface.co` | `bootstrap`; `worker`, if the cache lacks a model | once per model: `all-MiniLM-L6-v2`, `gliner_large-v2.1`, and `CyNER-2.0-DeBERTa-v3-base` when `CYNER_ENABLED=true` | `HF_HUB_OFFLINE=1` (`setup.sh --offline` sets it), once the cache is filled |
| `github.com` and `rules.emergingthreats.net`: the corpora listed in `detection_corpora.yaml` | `bootstrap`; `app` (Settings → Redownload) | on demand | `bootstrap --no-corpora` |
| `cve.circl.lu` | `worker` (Stage 2f); `app` (finalize) | for a CVE not yet in the cache | `CVE_ENRICHMENT`, off by default |
| any public web address an analyst submits | `app`'s Chromium, through `capture-proxy` | the URL tab | `CTI_INSTALL_CAPTURE=false` |
| `registry.ollama.ai` | `ollama` | `ollama pull` | — |

Image pulls (GHCR, Docker Hub) are made by the Docker daemon, not by a
container. The web UI loads no fonts from Google: Inter, Source Serif 4 and
JetBrains Mono are served from the app image (`frontend/public/fonts/`), so an
analyst's browser makes no request to `fonts.googleapis.com`.

**Stage 5 downloads nothing.** The STIX JSON schemas ship with the
repository (`pipeline/data/stix2_json_schemas/`), and the image installs them
at build time (ADR-0069, amendment of 2026-10-10). Until then, Stage 5
fetched them from GitHub on every run, could not install them on the
read-only filesystem, and left every bundle `unverified`.

**Why one store now.** ADR-0045 moved the per-report tables to PostgreSQL so
several processes could write them and the API could be stateless, while
keeping the detection corpus on SQLite: it was an FTS5 full-text index with
planner hints PostgreSQL had no equivalent for. ADR-0053 revisited that:
FTS5's word-boundary matching has a direct `tsvector`/`GIN` equivalent (the
corpus's `MATCH` queries are all quoted-phrase lookups, not free-text
ranking), and the one SQLite planner hint the corpus code relied on was
defeating a SQLite-specific query-planner gap that PostgreSQL's cost-based
planner does not share. **CTIParsor no longer supports SQLite at all** —
`DATABASE_URL` is mandatory, for the container stack, a legacy host install
and the test suite alike. In code this is `api.db.get_conn()` for the job store
and `api.db.get_rule_conn()` for the rule store; both resolve to the same
PostgreSQL connection today, kept as two accessors in case the corpus ever
needs a database of its own.

## 3. The life of a report

The same sequence serves both workflows. The `opt` blocks are what an enrich
job adds, when the analyst also gives a STIX 2.1 bundle to enrich (ADR-0090);
[docs/pipeline.md](pipeline.md#stages) draws the stages of both.

```mermaid
sequenceDiagram
    participant U as analyst / UI
    participant A as app (api)
    participant DB as postgres (jobs + rules)
    participant W as worker
    participant P as pipeline subprocess
    opt enrich mode
        U->>A: POST /api/baselines/inspect (the STIX 2.1 bundle)
        A-->>U: what the job would keep, nothing stored
    end
    U->>A: POST /api/upload (+ baseline_stix in enrich mode)
    A->>A: write uploads/<id>.pdf on cti-state
    A->>DB: INSERT jobs (status=uploaded, pipeline_mode full or enrich)
    opt enrich mode
        A->>DB: INSERT job_baselines (the bundle as received, its match index), same transaction
    end
    A->>DB: status=queued + progress event "queued" + NOTIFY ctiparsor_job_queued
    A-->>U: 202 {job_id, status: queued}
    Note over W,DB: WorkerLoop blocks on LISTEN (fallback WORKER_POLL_S)
    W->>DB: WITH next_job AS (... FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE jobs SET status='processing', worker_id, heartbeat_at=NOW() ... RETURNING
    W->>P: spawn (models load here, ~4.4 GB)
    opt enrich mode
        P->>DB: the baseline intake again, with the JSON schemas (job_baselines.validated=1)
    end
    P->>DB: entities, relationships, progress events per stage
    opt enrich mode
        P->>DB: Stage 3r's enrichment_status on each row, and the bundle entries it imports
    end
    W->>DB: heartbeat_at=NOW() every WORKER_HEARTBEAT_S
    U->>A: GET /api/jobs/<id>/progress (SSE)
    A->>DB: read progress_events since last id
    A-->>U: events
    P->>DB: bundle_json (enrich: merged into the baseline) + Stage 5 verdict, status=for_review
    P-->>W: exit 0 (watcher frees the slot)
    U->>A: review, finalize, coverage, export
    A->>DB: read jobs / entities / detection_rules
```

Three properties fall out of this:

- **The tables are the queue.** There is no broker. `api/queue_loop.py`
  serves both `jobs` (indexed by `idx_jobs_status_created` from migration v0032)
  and `rebuild_jobs` (indexed by `idx_rebuild_jobs_status` from migration
  v0025, coalescing async `POST /api/jobs/{id}/finalize` requests per `job_id`).
  Claims use atomic CTEs with `FOR UPDATE SKIP LOCKED` (`claim_next_queued`,
  `claim_next_rebuild`) so concurrent workers never contend on the same row.
  Workers wake immediately on PostgreSQL `LISTEN/NOTIFY` (`ctiparsor_job_queued`
  and `ctiparsor_rebuild_queued`, empty payload, emitted inside the enqueueing
  transaction) via `selectors.DefaultSelector()`, falling back fail-soft to
  `WORKER_POLL_S` (2 s) if the listener connection fails or drops. Several
  workers cannot run the same report or rebuild because of the lease: a
  `processing` job or `running` rebuild whose `heartbeat_at` is older than
  `WORKER_LEASE_TIMEOUT_S` (180 s) on PostgreSQL server `NOW()` is requeued by
  whichever worker notices — removing any worker clock-skew assumption
  (ADR-0046, amended 2026-12-18).
- **A crash costs the run, not the report.** The pipeline runs in a
  subprocess; an OOM kill or a native crash ends that process, the worker's
  watcher marks the job `failed` and frees the slot. A worker that dies
  mid-report leaves a row whose lease expires; the next worker resumes it
  from its Stage 3 checkpoint, which is kept until the result is stored
  (ADR-0158). A job claimed `JOB_MAX_ATTEMPTS` times (default
  3) is marked failed, not requeued, so a report that kills its worker every
  time stops (ADR-0097 item 20).
- **The UI never talks to a worker.** Progress, review and export all read
  the job store through the API, which is why the API can be restarted or
  scaled while reports run.

## 4. Configuration in one place

Everything is in `.env`; `.env.example` documents each variable. The
container stack reads the same file twice — once to fill its own `${...}`
values, once to pass it to every container — so the LLM keys, the pipeline
flags, the database password and the resource limits live together.

| Variable | Host install (legacy) | Container stack |
|---|---|---|
| `DATABASE_URL`, `PGPASSWORD` | **required** (ADR-0053: no SQLite fallback) — points both stores at PostgreSQL | set by compose to the `postgres` service |
| `CTI_DB_PASSWORD`, `CTI_DB_USER`, `CTI_DB_NAME` | unused | required password; user and database created on first start |
| `CTIPARSOR_ROLE` | `all` (default), or `api` / `worker` for a split install | set by compose per service |
| `WORKER_MAX_CONCURRENT` | reports in flight in the API process | reports in flight **per worker container** |
| `WORKER_HEARTBEAT_S`, `WORKER_LEASE_TIMEOUT_S`, `WORKER_POLL_S`, `WORKER_DRAIN_S` | the lease and loop timings | same |
| `CTI_BIND`, `CTI_PORT`, `CTI_TLS_BIND`, `CTI_TLS_PORT` | unused | where the host publishes the API and the proxy |
| `CTI_<SERVICE>_CPUS`, `CTI_<SERVICE>_MEMORY` | unused | per-container limits (see §6) |
| `JOB_MAX_ATTEMPTS` | the claims a job gets before it is failed, default 3 | same |
| `API_HOST`, `API_PORT`, `API_RELOAD` | the bind address of the single process | forced by compose; the host side is `CTI_BIND` |

## 5. Security controls, and their limits

| Control | Where | What it stops |
|---|---|---|
| non-root user 1001, `/app` owned by root, read-only root filesystem, tmpfs scratch | `app`, `worker`, `bootstrap` | a parser or renderer exploit cannot get root or rewrite the code |
| every Linux capability dropped, `no-new-privileges` | all services | no privilege escalation path |
| seccomp profile that keeps the Chromium sandbox **on** | `app`, `worker` | a hostile web page stays inside Chromium's user namespace (`docker/seccomp-chromium.json`, which had to allow `chroot` for the zygote) |
| pids limit 4096 | `app`, `worker`, `bootstrap` | a fork bomb from a hostile document |
| `backend` network is internal | `postgres` | the database has no route to the internet, even if compromised |
| three networks | all | the proxy never sees the database or the LLM; the LLM never sees the database |
| no published port except the API on loopback and the proxy | all | nothing else is reachable from outside the host |
| PostgreSQL `scram-sha-256` for every connection, password via `PGPASSWORD` | `postgres`, `app`, `worker` | no plaintext or trust auth; the password is never in a URL that could be logged |
| secrets excluded from the image (`.dockerignore`), passed by `env_file` | build | an image pushed to a registry carries no key and no report |
| pinned base images, CPU-only torch, memory and CPU limits | build, compose | no `latest`, no 2.2 GB of CUDA wheels, no runaway container |

What it does **not** do, stated plainly: with `AUTH_MODE=off`, the default,
the application has no authentication. Anyone who can reach the API port
shares one workspace and can read, edit and delete every report. With
`AUTH_MODE` set to `local`, `oidc` or `both`, every `/api` route needs a
signed-in user or an API token, apart from `/api/health` and the sign-in
routes, and each operation needs one of three roles,
`reader`, `analyst` or `admin` ([docs/deployment.md](deployment.md#authentication)).
The proxy profile puts a password in front; it does not add users. Traffic between containers is not TLS (it never
leaves a private bridge on one host; see `docs/deployment.md` for the
multi-host case). API keys are readable through `docker inspect` by whoever
holds the Docker socket.

## 6. Sizing

Measured on this codebase; adjust in `.env`.

| Service | CPUs | Memory limit | Reserved | Basis |
|---|---|---|---|---|
| `app` | 2 | 3 GB | 512 MB | 130 MB idle; a Settings-page corpus rebuild peaked at 2.2 GB |
| `worker` | 4 | 6 GB | 4 GB | 4.4 GB per report plus the supervisor; add 4.4 GB per extra `WORKER_MAX_CONCURRENT` |
| `postgres` | 1 | 512 MB | 128 MB | a few MB per report, plus the detection-rule corpus since ADR-0053 (87 k rows, a GIN index per rule for `tsvector` search) — re-measure `shared_buffers`/the memory limit against the real corpus size rather than assuming the pre-ADR-0053 figure still holds |
| `proxy` | 0.5 | 128 MB | — | nginx |
| `bootstrap` | 2 | 4 GB | — | downloads plus the rule parse |
| `ollama` | 8 | 12 GB | — | a 7B model in Q4 on CPU; 27B needs ~18 GB and a GPU |

Throughput scales by adding workers (`docker compose up -d --scale
worker=2`), each with the limit above, on one host; several hosts would need
the uploads on shared or object storage, which is not done — the rule store
no longer needs it, ADR-0053 already centralised it in PostgreSQL, reachable
from any host with `DATABASE_URL`.

## 7. Decisions, and what was rejected

| Decision | ADR | Rejected alternatives |
|---|---|---|
| one application image with several commands (`serve`, `worker`, `bootstrap`, `cli`, `check`) | 0044 | separate images per role; a frontend container; baking models into the image |
| no database container at first, then PostgreSQL for the job store only | 0044 → 0045 | PostgreSQL for everything (the FTS5 corpus cannot move); an ORM; a routing connection that picks a store by table name |
| a driver adapter (165 lines) instead of rewriting the SQL | 0045 | SQLAlchemy; PostgreSQL-only with no SQLite path |
| the `jobs` and `rebuild_jobs` tables as the queue, a server-clock lease, `FOR UPDATE SKIP LOCKED` and `LISTEN/NOTIFY` for multiple workers | 0046 | Celery/RQ/ARQ + Redis (separate broker rejected) |
| Chromium stays in the app image, sandboxed by seccomp | 0044 | a browser container (deferred; the next hardening step) |
| publish the image to GHCR, gated on the smoke test | 0047 | Docker Hub (a second account and secret for no new capability); publishing every PR |
| one read-only status endpoint for backlog and worker liveness | 0048 | a Prometheus exporter (this codebase's first metrics dependency, for a question one endpoint answers); a frontend dashboard panel (deferred, not rejected) |
| the detection-rule corpus moves onto PostgreSQL too (`tsvector`/GIN replaces FTS5, the `INDEXED BY` hint is dropped, not translated); SQLite removed entirely, `DATABASE_URL` mandatory | 0053 | keeping SQLite as a fallback (rejected: the whole point was one engine, not a second dialect path nobody exercises); PostgreSQL-only for the corpus while keeping a SQLite job-store fallback (inconsistent — the corpus was the harder half to move) |

## 8. Operating it: image delivery and backlog visibility

Two things a deployment needs day to day, neither of them the deployment
model itself:

- **Getting the image onto a second host.** Every push to `main` publishes
  to `ghcr.io/stixaly/ctiparsor`, tagged `latest` and `sha-<full sha>`, gated
  on the same smoke test the container-image CI job already runs
  (ADR-0047). `docker compose pull` then `up` uses it without a local
  build — verified against this repo's own compose file, not assumed.
- **Seeing whether the queue is backing up.** `GET /api/queue/status`
  reports job counts by status, the oldest queued report's age, and each
  worker's heartbeat freshness against its lease — the lease ADR-0046
  introduced, made visible instead of only inferred from logs (ADR-0048).
  No new dependency; deliberately not a Prometheus exporter, which this
  codebase carries none of today.

## 9. What is next

In the order the ADRs recommend: a browser container through Playwright's
remote mode (moves the riskiest surface out of the container that holds the
database credentials), and TLS with certificate verification to PostgreSQL for
deployments that span hosts.

## See also

- [docs/docker.md](docker.md) — running the stack day to day
- [docs/upgrading.md](upgrading.md) — moving an existing install to this layout
- [docs/deployment.md](deployment.md) — serving several analysts: bind address, exposure, TLS proxy, systemd
- [SECURITY.md](../SECURITY.md) — threat model
- ADRs [0044](adr/0044-container-images.md), [0045](adr/0045-postgresql-for-the-job-store.md),
  [0046](adr/0046-worker-container.md), [0047](adr/0047-publish-image-to-ghcr.md),
  [0048](adr/0048-queue-status-endpoint.md), [0053](adr/0053-postgresql-only-sqlite-removed.md)
