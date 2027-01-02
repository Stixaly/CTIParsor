# Running CTIParsor in containers

This guide covers installing, developing and deploying CTIParsor using
Docker Compose — the only supported way to do any of the three (ADR-0054).
`setup.sh` only prepares the environment (`.env`, secrets, a Docker check);
everything here happens through `docker compose`. Air-gapped installs are
also Docker-based now (ADR-0054 redesigned ADR-0040's bundle around
`docker save`/`load` — see the [README's offline section](../README.md#offline-air-gapped-installation)
and `scripts/package_offline_docker.sh`). See ADR-0044 for the architectural
decisions behind the containerization itself.

## What you get

- **Images**: two, built from the same commit by one Dockerfile (`--target`,
  #1067 / ADR-0133), measured 2026-12-17 on this workstation (Docker 29.10,
  `docker images` disk usage):
  - `ctiparsor:local` — the **`api`** target, **2.07 GB** (was 4.31 GB for the
    single image): the React UI (`frontend/dist`), the light Python 3.14 venv
    (`requirements/requirements-api.lock.txt`: the API, fastapi/uvicorn/psycopg/
    stix2/yara-python, Playwright's driver — no ML stack, the API never loads a
    model), and Chromium (`/ms-playwright`) for the URL tab.
  - `ctiparsor:worker` — the **`worker`** target, **3.51 GB**: the full venv
    (`requirements.lock.txt` + torch CPU, transformers, gliner…), tesseract/poppler
    for OCR. **No** `frontend/dist`, **no** `/ms-playwright`, no API port —
    verified inside the container. It also serves `bootstrap`.
  - `ctiparsor:dev` — the `dev` target, only with `--profile dev`: the worker
    image plus the CI tools (ruff, mypy, pytest-cov), never shipped.
- **Volumes** (Compose prefixes them with the project name, so `docker volume ls` shows `ctiparsor_cti-state` and so on):
  - `cti-state`: uploaded sources, exported bundles, `db-identity.json`, the private corpus overlay — back it up together with the database ([Data and backups](#data-and-backups)). No database file lives here any more (ADR-0053).
  - `pg-data-18`: the PostgreSQL 18 job store AND rule store (jobs, entities, relationships, progress, policy, figure and CVE caches, plus the detection-rule corpus since ADR-0053) — back it up together with `cti-state` ([Data and backups](#data-and-backups)).
  - `cti-cache`: HuggingFace models, Sigma/YARA/Suricata corpora — rebuildable with `bootstrap`.
  - `ollama-models`: (Only if using the `ollama` profile).
- **Services**: `app`, `worker`, `postgres` and `capture-proxy` always run. `app` runs the `api` image and only accepts and queues reports (`CTIPARSOR_ROLE=api`) and never loads a model; `worker` runs the `worker` image, claims queued reports from the job store and runs each in an isolated subprocess, heartbeating the rows it owns so several workers can share the queue (ADR-0046) — scale it with `docker compose up -d --scale worker=2`; `postgres` is both stores (ADR-0045, ADR-0053: PostgreSQL 18, on the internal network only, running as the image's `postgres` user with every capability dropped and a read-only root; `CTI_DB_PASSWORD` in `.env` is required). `capture-proxy` is a Squid egress filter the URL-capture tab's Chromium goes through, so it can reach public addresses only (see *Security model*). You can enable these additional services.
  - `backup`: scheduled backups of the database and `cti-state` (see *Data and backups*). Its one-shot `backup-init` runs first and gives the status volume to uid 70.
  - `bootstrap`: one-shot initialisation (models, corpora, rule store), the `worker` image and the same hardening.
  - `ollama`: a local LLM with no published port, reachable by `app` at `http://ollama:11434`. It runs as uid 1001; its one-shot `ollama-init` runs first and gives the model volume to that user.
  - `proxy`: TLS + password (nginx, unprivileged) in front of `app`; the only thing worth publishing on a network.
  - `inbox`: imports the files deposited in a folder ([drop folder](inbox.md)); it is in `compose.inbox.yaml`, not in a profile.
  - `monitoring` adds Prometheus and Grafana. Follow the [monitoring instructions](operations.md#grafana-dashboard-and-monitoring-profile-945) to set the admin password or restore the full Grafana image.
- **Not in the images**: the models (2.6 GB) and corpora (0.2 GB) are downloaded once into `cti-cache` by `bootstrap`, so a code change rebuilds in minutes. `docs/`, `tests/`, `evaluation/`, `fuzz/` are left out too (`.dockerignore`, and the Dockerfile copies explicit paths, not `COPY . /app/`).

Known limits: no GPU (torch is the CPU build); `git` has no repository inside the container, so bundle-staleness checks (ADR-0035) answer "undecidable" and the revision recorded in each bundle comes from the `GIT_REV` build argument (`make docker-build` sets it, a bare `docker compose build` records nothing). Docker Desktop on Windows and docker-ce inside WSL2 both work; the repository may live on the Windows drive, the named volumes live in the Linux VM.

```text
analyst ──https──> [proxy 8443] ──> [app :8000, role api] ──┐
analyst ──http (loopback)────────>        │                 │
                                          │ queue (jobs)    │ progress, review, export
                                          v                 │
                                   [postgres, job store] <──┤
                                          ^                 │
[worker x N, role worker] ── claim/heartbeat               │
      │  pipeline subprocess (models)                       │
      ├── uploads/output on cti-state <─────────────────────┘
      ├── models/corpora on cti-cache
      └── LLM: [ollama :11434] (profile) or a provider API
```

The full map with data flow and the reasoning is in [docs/architecture.md](architecture.md); moving an existing install here is [docs/upgrading.md](upgrading.md).

## Prerequisites

- Docker Engine 24+ with BuildKit (default).
- Docker Compose v2.24+ (`docker compose version`).
- Disk space: ~6 GB for the two images (api 2.07 GB + worker 3.51 GB unpacked, measured 2026-12-17; about 1.4 GB to download), ~5 GB for volumes after bootstrap (`cti-cache` 2.8 GB, the database with its rule store 1.6 GB; measured on 2026-11-08); an upgrade pulls the next images beside the old ones.
- RAM and CPU: every container declares a limit and a reservation in `compose.yaml`; the defaults below are measured for one report at a time and add up to about 10 GB and 8 CPUs for the always-on services. Override any of them in `.env` (`CTI_<SERVICE>_CPUS`, `CTI_<SERVICE>_MEMORY`).

| Service | CPUs | Memory limit | Reserved | Why |
|---|---|---|---|---|
| `app` | 2 | 3 GB | 512 MB | 130 MB idle; a Settings-page corpus rebuild parses 87 k rules in-process and peaked at 2.2 GB |
| `worker` | 4 | 6 GB | 4 GB | 4.4 GB per running report (ADR-0037) plus the supervisor; raise by 4.4 GB per extra `WORKER_MAX_CONCURRENT` |
| `postgres` | 1 | 512 MB | 128 MB | the job store is a few MB per report |
| `proxy` | 0.5 | 128 MB | — | nginx |
| `bootstrap` | 2 | 4 GB | — | model downloads and the same rule parse |
| `ollama` | 8 | 12 GB | — | a 7B model in Q4 on CPU; a 27B one needs ~18 GB and a GPU |

When the worker hits its limit the kernel's OOM killer takes the largest process in the container, the pipeline subprocess, and the report is marked `failed`; the supervisor and the API are unaffected.

## Refreshing service images

On first start, Compose builds missing local images for PostgreSQL and,
when enabled, nginx (`proxy`), Ollama (`ollama`), Prometheus and Grafana
(`monitoring`). The build needs access
to Docker Hub and the Alpine package repositories, plus Ubuntu repositories
for Ollama. [The Dockerfile](../docker/patched/Dockerfile) pins the base
images by digest and checks the minimum versions of `krb5-libs` in PostgreSQL,
`zlib` in nginx and `perl-base`, `libc6`, `libc-bin` and `libexpat1` in Ollama. The backup
services share the PostgreSQL image.

Allow extra time on the first `monitoring` build. It compiles `prometheus`
and `promtool` with Go 1.27.5 and `golang.org/x/net` v0.64.0, using the
release's web UI. The build downloads both archives from GitHub by SHA-256
and needs access to the Go module proxy and checksum database. The Grafana
build copies the signed Prometheus plugin from the full image into the slim
image of the same version. Building the API or worker from source also
requires access to `raw.githubusercontent.com` for the pinned CPython fix.

`docker compose pull` leaves these local images unchanged. To refresh them on
a connected host, set `COMPOSE_PROFILES` to the profiles you use in `.env`
(for example `COMPOSE_PROFILES=proxy,ollama`). From the release directory run

```bash
bash scripts/rebuild_service_images.sh && docker compose up -d
```

The script rebuilds PostgreSQL and the enabled proxy, Ollama and monitoring
images with `--no-cache`. Allow for a database restart when the image changes.

For an air-gapped host, regenerate the bundle on a connected machine of the
same architecture with `bash scripts/package_offline_docker.sh`. Include
`--with-proxy` for nginx and `--with-llm` for Ollama as needed. To include
both monitoring images, enable `monitoring` in `COMPOSE_PROFILES` on the
packaging host and on the target. Use the supplied profile for this bundle.
Prepare the Grafana password file on the target before starting it. Transfer the
bundle and the source tree from the same commit, then follow the
[offline installation steps](../README.md#offline-air-gapped-installation).

## Pulling a pre-built image (ADR-0047)

The [README quick start](../README.md#quick-start) pins the release's API
and worker images by digest in `.env`. `docker compose pull` fetches both.
Since #1067/ADR-0133 there are two images,
both built from the same commit by CI and published under two GHCR packages,
`ghcr.io/stixaly/ctiparsor` (the `api` target) and
`ghcr.io/stixaly/ctiparsor-worker` (the `worker` target):

```dotenv
# .env
CTI_IMAGE=ghcr.io/stixaly/ctiparsor@sha256:<digest of the api image from the Release notes>
CTI_WORKER_IMAGE=ghcr.io/stixaly/ctiparsor-worker@sha256:<digest of the worker image>
```

`docker compose up` builds a service only when its image is not present
locally. With a digest it cannot build it at all: when the pull fails, `up`
stops with `build tag cannot contain a digest` instead of starting a build
from the files beside it (measured on Compose 5.6). A tag such as `0.2.0` or
`latest`, absent locally and not pulled, would be built from source under that
name.

Every push to `main` also publishes the images of that commit, as
`sha-<full commit sha>` and `latest`, in both packages: images to test, not
releases. `latest` moves with `main`; the tags list at
`github.com/Stixaly/CTIParsor/pkgs/container/ctiparsor` and
`.../pkgs/container/ctiparsor-worker`.

Since the first release, 0.1.0 on 2026-10-17, `ghcr.io/stixaly/ctiparsor:X.Y.Z`
names a released image: the same digest as the `sha-` tag of the release's
commit, with nothing rebuilt (ADR-0085). `X.Y` is set too and follows the highest
patch release of that line. A registry tag name can be pushed again and a digest
cannot change, so the Release notes give the digests, and `.env` pins them, as
above (see [releasing.md](releasing.md)); for 1.2.2:

```dotenv
# .env
CTI_IMAGE=ghcr.io/stixaly/ctiparsor@sha256:a5100898e4bb286c4bf2d374a87c59197984b320bb98148ca03bf1e43651d28b
CTI_WORKER_IMAGE=ghcr.io/stixaly/ctiparsor-worker@sha256:7403eef3673f0a0a3c64e7a0fad8b56f81b9073c4709d62b1e8638565ef9cc8c
```

(1.0.0 and earlier predate #1067: they shipped one image, so they have no
`CTI_WORKER_IMAGE` to pin.)

1.2.2, the latest release, is the image of commit fb20b0c, digest
`sha256:a5100898e4bb286c4bf2d374a87c59197984b320bb98148ca03bf1e43651d28b`, and its worker image
`sha256:7403eef3673f0a0a3c64e7a0fad8b56f81b9073c4709d62b1e8638565ef9cc8c`; on 2026-12-31 the names `1.2.2`, `1.2`, `latest` and
`sha-fb20b0c4adbf4ed7e4fb6d6f69a35c2d0aa14725` all pointed to them.
1.2.1 is the image of commit 3aa3c51, digest
`sha256:7133ea76dca5a2c130da9f8b76e9a94d8e7c6c0047042ad6553ed6610ec388ba`, and its worker image
`sha256:84c2ffa63b33b0c9fc69bb8f3da455a90958b8b28b230df48c8638e57de1ccd7`.
1.2.0 is the image of commit cc65127, digest
`sha256:610f47c7b7867c7eb99a17b835446715bbf6a0b20c33edd938a0319662d39858`, and its worker image
`sha256:45d009462cdc7a9ba253cd31de31234c347848991b66563658a98ea5d462e999`.
1.1.0 is the image of commit 5ce8d9e, digest
`sha256:ae333094d46f8dde58354f70c07647b5db9266831ce60a33e8b3dc48ae913fd1`, and its worker image
`sha256:86891982f013216072bdad2a0992ee4c9a11caa783dcbec3dafc65b590310b27`; on 2026-12-21 the names `1.1.0`, `1.1`, `latest` and
`sha-5ce8d9ea3a4dbc0e7bb22d8464f3356fd8f138c8` all pointed to them.
1.0.0 is the image of commit ee7847f, digest
`sha256:93fc081530d1f7f014221935ffb05ba2ecf3fa166e4de6af483806c5621af28d`; on
2026-11-15 the names `1.0.0`, `1.0` and `sha-ee7847f359cbc5001a871768439e33439a0b7d94`
all pointed to it. 0.8.0 is the image of commit 5b6b5c3, digest
`sha256:a2637595871c918473e1df1d15a5fcfb8675b74a92aefc66f640d100765d8d7f`; on
2026-11-14 the names `0.8.0`, `0.8` and `sha-5b6b5c3149563c3e8f368e07ec08775e14f8b5d0`
all pointed to it. 0.7.0 is the image of commit 4897510, digest
`sha256:fff73b810778a9302d4a54bbf9463f700a945c0dfaecc3bec2a28e7e286d25b8`; on
2026-11-10 the names `0.7.0`, `0.7` and `sha-4897510acb2146d7a201473cacdfc58c0c575d59`
all pointed to it. 0.6.0 is the image of commit 45aa96c, digest
`sha256:7183e35d13b77c3a34af548e23fa768b4fe8be19fa2e81476e358a336c9b0df4`; on
2026-11-08 the names `0.6.0`, `0.6` and `sha-45aa96cffec23e26134887cb39132a81a8ec91b1`
all pointed to it. 0.5.0 is the image of commit 7e45996, digest
`sha256:fbb49c4082bdbdc3d5cf9d46438d4f173ad734ad6d3f4883de38fbf75b09087f`; on
2026-11-07 the names `0.5.0`, `0.5` and `sha-7e45996b40a1ec1731a630232a13ae597648b8ff`
all pointed to it. 0.4.0 is the image of commit ea6ba55, digest
`sha256:a8f33b4c23f91081e80cad9f65b21f81de4dd8fc4be1b6fe58e215ce30167c65`; on
2026-11-07 the names `0.4.0`, `0.4` and `sha-ea6ba5508730aedb36a89e8b3ae0f5378ef9721e`
all pointed to it. 0.3.1 is the image of commit 85ebe62, digest
`sha256:af0ce3063f1f7e71ccf7187cf35786e0d1befd47cc93c3ddba6ed843e856ca1d`; on
2026-11-06 the names `0.3.1`, `0.3` and `sha-85ebe621e60234ff6a0bb451c99bff15447a6b54`
all pointed to it. 0.3.0 is the image of commit e226775, digest
`sha256:cf6bdc47e541aefc9816b3f1dee492d0729acac08c83dbf9690206882d4a69c8`; on
2026-11-06 the names `0.3.0` and `sha-e226775cfb5fe892ffac902f2c82b1be057a5494`
all pointed to it. 0.2.0 is the image of commit ce59cfb, digest
`sha256:f7ea0d3f9d44692b8b08ed31dae5b1738ab19a88bc1cce856d7a297320c95526`; on
2026-10-30 the names `0.2.0`, `0.2` and `sha-ce59cfb7025daf46fcb661b71c1ac7cd23f3f16b`
all pointed to it. 0.1.0 is the image of commit 4bdfa8f, digest
`sha256:80aca36a7cf3fbf9319ee828f8d4811bf90e56d94120a99776ba8df4cc71a773`; on
2026-10-24 the names `0.1.0`, `0.1` and `sha-4bdfa8f9b2b3916486b87019a40148d5d15d9239`
all pointed to it. Moving from 0.1.0 migrates the database; back it up first
([upgrading.md](upgrading.md#1-back-up-first)).

To check that a pulled image was built by this repository's CI, run the
`gh attestation verify` commands in [Verifying a release](releasing.md#verifying-a-release).

**One manual step, once:** a new GHCR package is private by default
regardless of the repository's visibility. After the first push, a
maintainer sets it to the visibility you want in the package's own GitHub
settings (Package settings → Change visibility) — nothing in the workflow
does this for you.

## Quick start

Installing a release, its archive and its image by digest, is the
[README's quick start](../README.md#quick-start); it also shows how to build
from source at a release tag. Either way, once `setup.sh` has written `.env`,
the stack starts the same:

```bash
docker compose up -d            # http://127.0.0.1:8000
docker compose --profile bootstrap run --rm bootstrap   # once: models, corpora, rule store
docker compose logs -f app
```

`docker compose up -d` starts `app`, `worker`, `postgres` and
`capture-proxy` — starting it does not by itself fetch or index the
detection-rule corpora, which live
in the same PostgreSQL database as the job store now (ADR-0045, ADR-0053).
Skip the `bootstrap` line above and Settings → Detection Corpora will show 0
rules for every corpus. Bootstrap clones and indexes every corpus in one
process; syncing corpora individually from Settings → Redownload instead
works too, but only **one at a time** — each sync rebuilds the whole store
(`replace_corpus_rules` per corpus, then a global dedup pass), and two
overlapping ones contend for the same rows.

`bootstrap` takes `--no-models` (skip the model downloads), `--no-corpora` (skip
the corpus clone and the rule store) and `--strict`, after the command itself:
whatever follows the service's name replaces its command, so `docker compose
--profile bootstrap run --rm bootstrap bootstrap --no-models` names it twice
(without the second `bootstrap`, the entrypoint stops on `exec: --: invalid
option`). With `--strict` it exits 1
when a model does not download, when the models do not load from the cache with
the network off (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`), or when a corpus
does not sync. The air-gap packager runs it with `--strict`
([offline section of the README](../README.md#offline-air-gapped-installation)).

## Development

Two `profiles: [dev]` services replace the old venv-based dev loop (ADR-0054)
— neither starts with a plain `docker compose up -d`:

```bash
docker compose run --rm dev pytest -v                   # or: make test (make ci: every CI check)
docker compose run --rm dev cli input/report.pdf        # CLI, same as make run-dir
docker compose --profile dev up frontend-dev             # Vite HMR -> http://localhost:5173
```

`dev` is the Dockerfile's `dev` stage — the `worker` image (#1067: the full
venv, all Python packages baked into /opt/venv) plus the lint, type-check and
coverage tools CI uses (`requirements/requirements-dev.txt`) —
`read_only: false`, with the repo bind-mounted live over `/app`: edits on the
host need no rebuild, a dependency change does (`docker compose --profile dev
build dev`).  The stage is never shipped: a build without `--target` stops at
`api`.  An air-gapped install has the `api` and `worker` images but not this
one, so its first `make test` needs the network once to build it.
`tests/` ships in this bind mount, not in the built image (`.dockerignore`
excludes it from `app`/`worker` on purpose). Bind-mounting `.` over `/app`
also replaces the image's `uploads`/`output`/`corpora` symlinks with this
repo's own directories, so `docker compose run --rm dev cli` reads/writes
those host paths directly. `frontend-dev` bind-mounts `frontend/` into a
plain `node:26-trixie-slim` container and proxies `/api` to the `app`
service (`VITE_API_PROXY_TARGET=http://app:8000`, set in `compose.yaml`).
Its `node_modules` is a named volume (`frontend-node-modules`), so the
container's root-run `npm ci` never writes into the checkout's
`frontend/node_modules`.  `make frontend-check` runs the frontend's lint,
type check and tests there.

## Configuration

Configuration is managed via the `.env` file (passed to the container via `env_file`).

### Compose Interpolation Variables

| Variable | Default | Role |
|---|---|---|
| `CTI_IMAGE` | `ctiparsor:local` | api image name:tag (the `app` service, `--target api`) |
| `CTI_WORKER_IMAGE` | `ctiparsor:worker` | worker image name:tag (the `worker` and `bootstrap` services, `--target worker`) |
| `CTI_GIT_REV` | empty | Build-arg `GIT_REV` |
| `CTI_INSTALL_CAPTURE` | `true` | Build-arg `INSTALL_CAPTURE` (Chromium) |
| `CTI_ENV_FILE` | `.env` | File passed as `env_file` |
| `CTI_BIND` | `127.0.0.1` | Host address for API |
| `CTI_PORT` | `8000` | Host port for API |
| `CTI_TLS_BIND` | `127.0.0.1` | Host address for TLS proxy; `0.0.0.0` or one address of the host opens it to other machines (`setup.sh --https` writes it) |
| `CTI_TLS_PORT` | `8443` | Host port for TLS proxy |
| `WORKER_MAX_CONCURRENT` | `1` | Parallel reports (≈ 4.4 GB RAM each) |
| `CTI_DB_PASSWORD` | **required** | Password of the `postgres` service; `openssl rand -hex 24`. `make docker-up` and `setup.sh` write it to `.secrets/db_password`, the file the services that need it mount; a plain `docker compose up` does not check it (see *Data and backups*). |
| `CTI_DB_USER` | `ctiparsor` | PostgreSQL role created on first start; the app connects as it |
| `CTI_DB_NAME` | `ctiparsor` | Database created on first start |

The app receives `DATABASE_URL=postgresql://<CTI_DB_USER>@postgres:5432/<CTI_DB_NAME>` and its password from `/run/secrets/db_password`, which the entrypoint reads into `PGPASSWORD` (`docker/entrypoint.sh`); a `DATABASE_URL` in `.env` is ignored inside the stack. Every connection authenticates with `scram-sha-256` (local socket included), the server publishes no port, and the services on its network are `app` and `worker`, plus `bootstrap`, `backup` and `dev` when their profile runs (`prometheus`, in the `monitoring` profile, lives in the network namespace of `app`). Changing `CTI_DB_USER` or `CTI_DB_PASSWORD` after the `pg-data` volume exists does not alter the server's role: run `ALTER ROLE ... PASSWORD ...` through `docker compose exec postgres psql`, or start from a fresh volume.

### Build arguments: `APP_UID` and `APP_GID`

The Dockerfile creates the user that runs the app with uid and gid `1001` (`ARG APP_UID=1001`, `ARG APP_GID=1001`). Both are build arguments, not Compose variables: `compose.yaml` does not pass them, so another uid or gid needs a plain `docker build`:

```bash
docker build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g) \
  --build-arg GIT_REV=$(git rev-parse HEAD) -t ctiparsor:local .          # default target: api
docker build --target worker -t ctiparsor:worker .                       # the worker image
```

The tag matches the default `CTI_IMAGE`, so `docker compose up` runs this image; it rebuilds only with `--build`. The other build arguments are `INSTALL_CAPTURE` and `GIT_REV` (the table above).

What must match the build:

- **Bind-mounted folders** (for example `./data/state`) must be owned by the same uid and gid as the image user, or the app cannot write to them. The named volumes take the owner from the image, so they need nothing.
- **The `/home/ctiparsor` tmpfs** in `compose.yaml` (`x-app-hardening`) is fixed to `uid=1001,gid=1001`. With other values, change that line too, or the home directory belongs to a uid the app does not run as.
- **`scripts/docker_smoke.sh`** checks that the app runs as uid 1001 (its step 6), so it fails on a non-default build.

### Forced Values

`compose.yaml` forces these values; they cannot be overridden by `.env`:
- `API_HOST=0.0.0.0`
- `API_PORT=8000`
- `API_RELOAD=0`

### LLM Endpoints

- **Anthropic**: Set `LLM_PROVIDER=anthropic` and `ANTHROPIC_API_KEY` in `.env`.
- **Ollama/LM Studio on Host**: Use `http://host.docker.internal:11434`. (`localhost` inside the container refers to the container itself).
- **Ollama Profile**: Set `OLLAMA_BASE_URL=http://ollama:11434` and run `docker compose exec ollama ollama pull mistral`.

### Keys in files

A value of `.env` is in the container's configuration, so `docker inspect` and
`docker compose config` show it. To keep a provider key or a token out of them, leave
its variable empty in `.env` and write the value in a file of the same name under
`.secrets/env/`:

```bash
mkdir -p .secrets/env && chmod 700 .secrets && chmod 755 .secrets/env
read -rs key && printf '%s' "$key" > .secrets/env/ANTHROPIC_API_KEY
chmod 644 .secrets/env/ANTHROPIC_API_KEY
docker compose up -d --force-recreate app worker
```

The names read are `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `MISTRAL_API_KEY`,
`OLLAMA_API_KEY`, `LMSTUDIO_API_KEY`, `VLLM_API_KEY`, `HF_TOKEN` and `METRICS_TOKEN`.
A file wins over `.env`; an empty file is ignored. The files are 644 because the
containers read them as another user; `.secrets` itself is 700, which keeps the other
accounts of the host out. Whoever controls the Docker socket can still read them.

`docker/entrypoint.sh` reads the files when a container starts, so a process added with
`docker compose exec` does not have the keys. Use `docker compose run`, which goes through
the script (see *CLI Mode* below).

If Docker created `.secrets/env` itself, because `docker compose up` ran before
`setup.sh`, the directory belongs to root: `sudo chown "$USER" .secrets/env`.

## Data and backups

Data persists in named volumes. Two of them hold what you cannot rebuild: `cti-state` (uploaded sources, exported bundles, `db-identity.json`, the private corpus overlay) and `pg-data-18` (every report with its decisions, baseline and bundle, AND the detection-rule corpus, since ADR-0053). A backup is both, taken at one moment: a dump of the database and an archive of `cti-state`. It holds every report at its TLP: keep it as you keep the reports. It holds neither `.env` (your configuration and its secrets) nor, with the `proxy` profile, `docker/nginx/` (certificate, key, htpasswd): keep a copy of those apart, readable by you only. `cti-cache` (models, corpus clones) is not backed up: `bootstrap` downloads it again.

The database commands below need the password even on the local socket (`compose.yaml` sets `scram-sha-256` for it too). They read it inside the container from the mounted secret, so it never appears on the host's command line. They name the role and the database `ctiparsor`: with another `CTI_DB_USER` or `CTI_DB_NAME`, write yours in their place. The `cti-state` commands run `tar` in a one-off container of the `app` service, as the user the app runs as: Compose mounts the volume of the project it runs in, whatever the project's name, and a bind mount (below) the same way.

**Backup**, from the directory of `compose.yaml` and `.env`. `umask 077` makes the two files readable by you only, since they hold every report at its TLP; each command that writes one sets it in a subshell of its own, `( … )`, so that it does not stay set in your shell: files you unpack there later, such as the next release, must stay readable by the containers. `stamp` names both files with the date and the time, to the second: a second backup, even on the same day, writes new files and never truncates the last good ones, and the dump and the archive it was taken with carry the same stamp. `app` and `worker` stop first, so that no report changes between the dump and the archive; a report in progress goes back to the queue and resumes when they start again. `postgres` keeps running for `pg_dump`. Not while `bootstrap` runs.

<!-- scripts/check_backup_restore_docker.sh: BACKUP_COMMANDS -->
```bash
stamp=$(date +%F-%H%M%S)
docker compose stop app worker
(umask 077; docker compose exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_password)" exec "$@"' sh pg_dump -U ctiparsor -d ctiparsor -Fc > ctiparsor-$stamp.dump)
(umask 077; docker compose run --rm --no-deps -T --entrypoint tar app czf - -C /app/state . > cti-state-$stamp.tgz)
docker compose start app worker
```

**Check a backup** before you count on it (YYYY-MM-DD-HHMMSS: the stamp in the backup's file names). The first command prints how many tables the dump holds the rows of: every table of the database. The second prints how many files and directories the archive holds under `uploads/`. A damaged or truncated file stops either one with an error, even when the command has already printed some lines: each one fails if any part of it fails (`pipefail`, in a subshell that leaves your shell alone).

<!-- scripts/check_backup_restore_docker.sh: CHECK_COMMANDS -->
```bash
(set -o pipefail; docker compose exec -T postgres pg_restore -l < ctiparsor-YYYY-MM-DD-HHMMSS.dump | grep -c 'TABLE DATA')
(set -o pipefail; tar tzf cti-state-YYYY-MM-DD-HHMMSS.tgz | grep -c '^./uploads/.')
```

**Restore** into an empty project: on another machine, or on this one under another project name (`export COMPOSE_PROJECT_NAME=ctiparsor-restored` in the shell that runs the commands; stop the old stack first, or give the new one another `CTI_PORT`). The install you took the backup from stays as it is until the restored one works. Volumes are named after their project (`<project>_pg-data-18`, `<project>_cti-state`), so a new project starts with empty ones. You need `compose.yaml`, `.env` and the two files. On another machine, run `bash setup.sh` in the checkout first, with your `.env` in place (or `make .secrets/db_password`): it writes `.secrets/db_password` from `CTI_DB_PASSWORD`, which every service mounts. Without that file Compose creates a directory in its place and `postgres` does not start: delete that directory, then run `setup.sh`. Keep `CTI_DB_USER` and `CTI_DB_NAME` as they were: the dump recreates its tables under that role. Passwords are not in the dump: the new project's `CTI_DB_PASSWORD` is the one that counts. Run the release that took the backup, or a newer one, which migrates the database at its first start; an older one refuses it.

The database first, then `cti-state`, then the stack. An app started on the restored `cti-state` before its database finds an empty database where `db-identity.json` remembers one with data, and refuses to start; its message suggests `make db-upgrade`, but here the answer is to restore the database, then start the stack again.

**The target must be the new, empty project.** Before the first line, `docker compose ps -a` must list no container: if it lists one, this shell names a project that exists (check `COMPOSE_PROJECT_NAME`). `pg_restore --single-transaction` restores everything or nothing: into a database that already holds tables it stops with errors and writes nothing. It must exit 0 and print nothing; if it does not, stop there and do not run the `tar` line. Remove the new project's volumes (`docker compose down -v`, in that project only) and start again. `tar --keep-old-files` replaces no file that is already there: an error on a file means the volume was not empty. A bind mount for `cti-state` (below) is not named after the project: point the new project's at an empty directory first.

<!-- scripts/check_backup_restore_docker.sh: RESTORE_COMMANDS -->
```bash
docker compose up -d --wait postgres
docker compose exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_password)" exec "$@"' sh pg_restore -U ctiparsor -d ctiparsor --single-transaction < ctiparsor-YYYY-MM-DD-HHMMSS.dump
docker compose run --rm --no-deps -T --entrypoint tar app xzf - --keep-old-files -C /app/state < cti-state-YYYY-MM-DD-HHMMSS.tgz
docker compose up -d
```

Then check the restored install: `curl -fsS http://127.0.0.1:8000/api/health` (your `CTI_BIND` and `CTI_PORT`) answers `{"status":"ok"}`, and the web UI lists your reports. The first start records the new PostgreSQL cluster in `db-identity.json`: `docker compose logs app worker` shows `[db] postgres:5432/ctiparsor/public is now on cluster ... with its data: recorded`. `cti-cache` starts empty: `docker compose --profile bootstrap run --rm bootstrap bootstrap --no-corpora` downloads the models again; the detection rules came back with the database.

**Remove a test project** once you are done with it: `docker compose -p ctiparsor-restored down -v` removes its containers, its networks and its volumes (`ctiparsor-restored_*`). `-v` deletes the volumes of the project `-p` names and of no other; read the name before you press Enter, since `-p ctiparsor` would delete the install itself.

**Make the restore the live install** on the same machine: restore the backup a second time, under the install's own project name, `ctiparsor`. The offline scripts (`scripts/package_offline_docker.sh`, `scripts/update_offline_corpora.sh`) and these docs name its volumes `ctiparsor_*`, so keep the install under that name rather than setting another one in `.env`. Once the restored project shows your reports, in a new shell where `COMPOSE_PROJECT_NAME` is not set: `docker compose down`, then `docker volume rm ctiparsor_pg-data-18 ctiparsor_cti-state` (the old install's database and files, for good; `cti-cache` stays), then the restore commands above. Until you remove it, the restored project still holds a copy of the data.

CI runs these commands as written here: `scripts/docker_smoke.sh --backup-restore` backs its stack up, checks the backup, restores it into a second, empty project, and compares every table and file (job `container-image`). `scripts/check_backup_restore.py` backs up a used install with the same `pg_dump`, `pg_restore` and `tar` flags, restores it into an empty database and directory, and compares every row, sequence, schema object and file (job `fast-tests`, ADR-0094 item 3).

**Scheduled backups** (profile `backup`, ADR-0097 item 19) run the backup above once a day. The `backup` service runs `docker/backup/run.sh` on the same PostgreSQL image as `postgres`. It mounts `cti-state` read-only, writes into a host directory of your choice, and keeps the newest pairs. It writes the outcome to a status file on the `cti-backup-status` volume, which the `app` service reads for its metrics ([Monitoring and alerts](operations.md#monitoring-and-alerts)).

Set the target in `.env`, then start the service:

```bash
# .env: a directory on another disk or an NFS share, not on this machine's system disk
BACKUP_TARGET=/mnt/backups/ctiparsor
docker compose --profile backup up -d backup
```

Before `backup` starts, a one-shot service, `backup-init`, runs `chown 70:70 /backup-status` on the status volume. A new volume takes the owner of its mount point in the image, and this image has none there, so the volume would be `root:root`, and `backup` could not write `status.json` there. `backup-init` runs as root with the `CHOWN` capability only, no network, no secret and a read-only root filesystem, and it exits. It runs on every `up` and `run` of the profile; a volume that is already owned by uid 70 is left as it is. `backup` itself keeps uid 70 with every capability dropped. You do not run it yourself.

In production the target must be off this host: another disk or an NFS share. The service refuses to back up without it: with `BACKUP_TARGET` unset, a run writes `ok: false` ("BACKUP_TARGET is not set") and copies nothing. The rest of the stack starts without it. The directory must be writable by uid 70, the `postgres` user the image runs the backup as. To run one backup now, outside the schedule, use `docker compose --profile backup run --rm -e BACKUP_RUN_NOW=1 backup`: it exits 0 on success and 1 on failure.

| Variable | Default | Role |
|---|---|---|
| `BACKUP_TARGET` | unset: the service refuses to run | Host directory the backups are written to; off this host in production |
| `BACKUP_TIME` | `02:30` | Daily run time, UTC, `HH:MM` |
| `BACKUP_KEEP` | `7` | Backup pairs kept, the newest first. A pair is one dump and one archive with the same stamp |

Each run writes `ctiparsor-YYYY-MM-DD-HHMMSS.dump` and `cti-state-YYYY-MM-DD-HHMMSS.tgz` (UTC), under a temporary name first. It checks both files the way *Check a backup* does, then renames them. A failed run deletes no older pair. Its status is `ok: false` with the error, and the app's `/metrics` shows it.

- **Different from the manual backup.** The scheduled run does not stop `app` and `worker`. A report that is running at that moment can be half in the archive, and the dump and the archive can disagree about it. For a backup you count on, stop the stack with the manual commands above, or check that no report runs at the scheduled time.
- **Recovery point.** With one run a day, the newest successful pair is at most a day old (RPO 24 h). `BACKUP_TIME` moves the run, not its frequency; manual backups between two scheduled runs shorten the gap.
- **Restore** is the *Restore* section above, with the names of the pair you choose. Run *Check a backup* on it first.
- **Stop it** with `docker compose --profile backup stop backup`. A run stopped in the middle removes its temporary files on TERM.
- **Secrets.** The service reads the database password from `.secrets/db_password`, as the other services do, and has no `.env` of its own. The backup files hold every report at its TLP: keep the target as restricted as the reports.

**Moving an existing SQLite-based install onto PostgreSQL** (one that ran
before ADR-0045/ADR-0053 keeps its reports and its rule corpus in
`cti_stix.db` — this repo's historical single-file layout — on `cti-state`;
run both migration scripts, in order, since they cover different tables):
```bash
docker compose run --rm app python scripts/migrate_jobs_to_postgres.py --sqlite /app/state/cti_stix.db --dry-run
docker compose run --rm app python scripts/migrate_jobs_to_postgres.py --sqlite /app/state/cti_stix.db
docker compose run --rm app python scripts/migrate_rules_to_postgres.py --sqlite /app/state/cti_stix.db --dry-run
docker compose run --rm app python scripts/migrate_rules_to_postgres.py --sqlite /app/state/cti_stix.db
```

**Bind Mounts:**
If you replace the named volume with a bind mount (e.g., `./data/state:/app/state`), you must fix permissions:
```bash
sudo chown -R 1001:1001 ./data/state
```
Otherwise, the entrypoint fails with `ERROR: /app/state is not writable by uid 1001`.

## Reaching it from other machines

By default, the API is bound to `127.0.0.1`.

**Option 1: Expose API directly (Insecure)**
Set `CTI_BIND=0.0.0.0` in `.env` and `AUTH_MODE=local` (or `oidc`, or `both`) first: with `AUTH_MODE=off`, the container stops at start when `CTI_BIND` is not loopback. Only use on trusted networks. See `docs/deployment.md` §2 and its Authentication section.

**Option 2: TLS Proxy (Recommended)**
Run `bash setup.sh --https` to automate certificate generation or validation,
`htpasswd` creation, `.env` updates (including `COMPOSE_PROFILES=proxy` and
`FORWARDED_ALLOW_IPS=*`), and config checks — see
[docs/deployment.md, Option C](deployment.md#option-c--tls--password-proxy-in-front).
Or configure it manually:
```bash
mkdir -p docker/nginx/certs
openssl req -x509 -newkey rsa:4096 -nodes -days 365 \
  -keyout docker/nginx/certs/cti.key -out docker/nginx/certs/cti.crt \
  -subj '/CN=cti.example.internal'
htpasswd -nBC 12 alice > docker/nginx/htpasswd   # bcrypt, prompts for the password (apt install apache2-utils)
chmod 644 docker/nginx/certs/cti.crt docker/nginx/htpasswd
chmod 640 docker/nginx/certs/cti.key && sudo chown 0:101 docker/nginx/certs/cti.key   # nginx runs as uid 101
echo "CTI_TLS_BIND=0.0.0.0" >> .env        # or one address of the host; without it, this machine only
docker compose --profile proxy up -d       # https://<host>:8443
```

The `proxy` profile accepts a request body of up to 72 MB (`client_max_body_size`
in `docker/nginx/default.conf`). That covers the largest upload with enrichment
on: a 50 MB report, a 20 MB STIX baseline and the 64 KB form. A proxy in front of
the API must accept at least 70 MB plus 64 KB too. The API then holds each route
to its own budget and answers 413 past it ([api.md](api.md#how-large-a-request-may-be)).

No `htpasswd` on the host, or an old `$apr1$` (MD5-based) entry: see
[deployment.md, option C](deployment.md#option-c--tls--password-proxy-in-front).

Also set `FORWARDED_ALLOW_IPS=*` in `.env` when using this profile. `proxy` and
`app` are separate containers on the `frontend` bridge network, so `app` sees
`proxy`'s bridge IP as the TCP peer — not `127.0.0.1`. Uvicorn only trusts the
`X-Forwarded-For` header nginx sets (`docker/nginx/default.conf`) from peers in
`forwarded_allow_ips`, which defaults to `127.0.0.1`. Left unset here, every
request looks like it came from the proxy container: the upload limit still
counts per signed-in user (`api/rate_limit.py`, #697 / PR #1157), so each
analyst keeps their own 10/minute, but everything keyed by address — the
sign-in routes (`key_func=get_remote_address` in `api/routes/auth.py`) —
becomes one shared quota on the proxy's bridge IP, and any future per-client
logic would misattribute the same way. `*` is safe in this topology only if two
things hold: `app`'s port is reachable only through `proxy` (`CTI_BIND`
defaults to `127.0.0.1`), and `proxy` replaces `X-Forwarded-For` with the peer
address (`$remote_addr`, as `docker/nginx/default.conf` does). If `proxy` appended
to the header instead, a client could send its own first entry and uvicorn would
believe it. With another load balancer in front of `proxy`, trust only that
balancer's address rather than `*` (not tested).
The host-install nginx setup in `docs/deployment.md` Option C does not need
this: there, nginx and the app share the same loopback interface, so the peer
already is `127.0.0.1` and the default applies.

Through this profile, `/metrics` is the one path nginx forwards without its
password, since a Prometheus bearer is not the Basic credential nginx checks.
nginx sets `X-Forwarded-For` on it, so the app answers it only with the
`METRICS_TOKEN` bearer, even from the host, and refuses it when the token is
unset ([operations.md](operations.md#monitoring-and-alerts)).

## Security model

| Control | Prevents |
|---|---|
| Non-root user (uid 1001) | Parser/Chromium bugs do not yield root in container |
| `read_only: true` + `tmpfs` | Code/venv/browser cannot be modified; state lives on volumes |
| `cap_drop: [ALL]` | No Linux capabilities, even if process is compromised |
| `no-new-privileges` | Setuid binaries cannot elevate privileges |
| Seccomp profile (`docker/seccomp-chromium.json`) | Docker's default profile plus `clone`/`unshare`/`setns`/`chroot` without a capability requirement, so the Chromium **user-namespace sandbox stays on** instead of the usual `--no-sandbox` shortcut. Without it Chromium dies at launch (`Check failed: sys_chroot("/proc/self/fdinfo/")`) and the URL tab answers 503. The kernel still checks the capability in the caller's namespace: the container process has none, the sandbox zygote owns its own. |
| `pids_limit: 4096` | Fork bombs from hostile documents are stopped |
| Four networks, `backend` marked `internal` | The database has no route to the internet even if compromised; the proxy cannot reach the database or the LLM; the LLM cannot reach the database. Only `app`, `worker` and the one-shot `bootstrap` sit on more than one network (and `dev`, when its profile runs) |
| `capture-proxy` (Squid, `docker/squid/squid.conf`) | The URL-capture tab's traffic (Chromium's requests and the request filter's fetches) is forced through an egress filter; a URL capture is refused without it, so it cannot be turned off by leaving the variable empty that blocks private/loopback/link-local/reserved destination ranges — an independent, network-layer re-check of `pipeline/web_capture.py`'s SSRF policy that closes the DNS-rebinding gap `_dns_pin_arg`'s docstring documents (a subresource on another host, resolved a second, uncoordinated time by Chromium itself) |
| Loopback bind by default | API reachable only from the host machine |
| Secrets via `env_file` | Image pushed to registry contains no keys or reports |
| Pinned base images, CPU-only torch | No `latest` tags, no unnecessary CUDA wheels |
| Log rotation (5 × 50 MB) | Disk does not fill up |

**What this does NOT do:**
- With the default `AUTH_MODE=off`, no application-level authentication (see `docs/deployment.md` §2).
- API keys are visible in `docker inspect` for anyone with Docker socket access: the LLM keys and every other value of `.env` reach the containers as environment variables. The database password is the exception (`compose.yaml` blanks `CTI_DB_PASSWORD` there; it is read from `.secrets/db_password`).
- Database is stored in plaintext on the volume.

## Day-to-day operations

What to watch — health, the queue and its workers, failed reports, disk, sizing — and what each signal does not say: [operations.md](operations.md).

**Logs:**
```bash
docker compose logs -f app
```

**Restart**, from the directory of `compose.yaml` and `.env`. The first
restarts the API and the pipeline; the second stops and removes every
container and network of the stack, then creates them again. Both keep the
volumes, so every report and the downloaded models stay. `restart` keeps
each container as it was created: a changed `.env` or a new image takes
`docker compose up -d`, which recreates the containers they change.

<!-- scripts/check_clean_install.sh: RESTART_COMMANDS -->
```bash
docker compose restart app worker
```

<!-- scripts/check_clean_install.sh: STOP_START_COMMANDS -->
```bash
docker compose down
docker compose up -d
```

A report in progress survives both: the worker gives it `WORKER_DRAIN_S`
(60 s) to finish, then puts it back in the queue, and the next worker runs
it again, from its Stage 3 checkpoint if it had one. `restart` returns once
the worker has stopped, up to 90 s later (`stop_grace_period`); the API is
back within seconds. `down -v` would delete the volumes, every report with
them. After a reboot, Docker starts the
stack again by itself (`restart: unless-stopped`), unless `docker compose
stop` or `down` stopped it before.

**Upgrade** to a new release: back up, then install the new release beside
the old one and start it, as [upgrading.md](upgrading.md#from-one-release-to-the-next)
shows. The volumes stay; schema migrations run at the first start of the
API, a worker or `bootstrap` on the new image, whichever comes first.

**CLI Mode (No API):**
```bash
docker compose run --rm -v "$PWD/input":/input:ro worker cli /input/report.pdf --output /app/output/report_bundle.json
```
*(Result is in the `cti-state` volume under `output/`.)*  Use `worker`, not
`app`: the `app` image is the slim `api` target — no ML models, no OCR (#1067) —
while the pipeline runs in the `worker` image.

**Diagnostic:**
```bash
docker compose run --rm worker check   # pipeline/ML dependencies of the worker image
docker compose run --rm app check        # API + URL-capture dependencies of the app image
```
*`check` reads `CTIPARSOR_ROLE` (set per service in compose.yaml) and skips the
rows the role does not run: the ML stages on `app`, the Chromium capture on
`worker`.

**Scaling the pipeline:**
```bash
docker compose up -d --scale worker=2          # two workers, each WORKER_MAX_CONCURRENT reports
```
Workers share the queue through the job store: each claims a report atomically, heartbeats it while it runs, and any worker requeues a report whose worker died. The API never runs a report itself (`CTIPARSOR_ROLE=api`), so it stays responsive while workers load models.

**Memory limits:**
Every service has one in `compose.yaml` (see *Prerequisites*); change them through the `CTI_<SERVICE>_MEMORY` / `CTI_<SERVICE>_CPUS` variables in `.env`. Each report runs in its own subprocess inside the worker, so when the worker's limit is hit the OOM killer takes the largest process in the container — the report's — and the supervisor marks that job `failed` (the same mechanism `api/worker.py` documents for systemd's `MemoryMax=`). Size the worker from `WORKER_MAX_CONCURRENT × 4.4 GB` plus 1 GB.

**Disk:**
`docker system df` shows what the stack holds. After a few rebuilds the BuildKit cache is the largest item (9.4 GB measured after two builds); `docker builder prune` reclaims it without touching images or volumes.

**GPU:**
Not supported in the image (torch CPU only).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `env file .env not found` | Missing `.env` | `cp .env.example .env` |
| `make docker-up` stops with `Set CTI_DB_PASSWORD in .env (e.g. openssl rand -hex 24, or just run: bash setup.sh)` | No database password in `.env` | `bash setup.sh` (it generates one when `.env` has none), or `echo "CTI_DB_PASSWORD=$(openssl rand -hex 24)" >> .env` then `make .secrets/db_password` |
| `password authentication failed for user "ctiparsor"` | `CTI_DB_PASSWORD` changed after the `pg-data-18` volume was initialised | Restore the old value, or `docker compose down -v` to start a fresh database (deletes every report) |
| Reports (or detection rules) processed before the PostgreSQL move are gone from the list | They are still in `cti_stix.db` on `cti-state` | Run the migration commands in *Data and backups* |
| `docker compose pull` reports `denied` | The GHCR package is still private and you are not authenticated, or the first publish hasn't landed yet | `docker login ghcr.io`, or build locally with `docker compose build` |
| `up` stops with `build tag cannot contain a digest` | The image `CTI_IMAGE` names by digest is not on this machine and could not be pulled: a mistyped digest, no network, or a host that is not x86-64 (the image is `linux/amd64` only) | Compare the digest with the Release notes; `docker compose pull` shows the registry's answer |
| Backlog is unclear — is the queue actually backing up? | Watching logs is guesswork | `curl -s localhost:8000/api/queue/status \| python3 -m json.tool` (with `AUTH_MODE` on, add `-H "Authorization: Bearer ctp_..."`) — `queue.depth` against `queue.max_depth`, `queue.oldest_queued_seconds`, each worker's `state` (`busy`, `idle`, `stale`) and `worker_summary` (ADR-0048, [operations.md](operations.md)) |
| A report stays `queued` forever | No worker container is running (`docker compose ps worker`; `worker_summary.alive` is 0 in the queue status), or every worker is at `WORKER_MAX_CONCURRENT` (`idle_slots` is 0) | `docker compose up -d worker`, or `--scale worker=2`; watch `docker compose logs -f worker` |
| A report sits in `processing` after a worker crash | The lease has not expired yet | It is requeued automatically after `WORKER_LEASE_TIMEOUT_S` (180 s) and resumes from its Stage 3 checkpoint |
| `worker` is `unhealthy` | The supervisor loop has not touched its liveness file for two minutes: it hangs, or its heartbeat does not reach the job store | `docker compose logs worker`; usually the job store is unreachable (`Exception in stamp_worker`) |
| `ERROR: /app/state is not writable by uid 1001` | Bind mount not chowned | `sudo chown -R 1001:1001 ./data/state` |
| URL tab 503 / logs say `Chromium sandboxing failed` or `sys_chroot` | Seccomp profile not applied (`docker run` without `--security-opt seccomp=docker/seccomp-chromium.json`, or compose invoked from another directory), or the image was built with `INSTALL_CAPTURE=false` | Run compose from the repository root; rebuild with `CTI_INSTALL_CAPTURE=true` |
| `WARNING: ANTHROPIC_API_KEY is unset` | Missing key in `.env` | Edit `.env`, `docker compose up -d` |
| `Connection refused` on `localhost:11434` | `localhost` is the container | Use `host.docker.internal` or `ollama` profile |
| First report very slow | Bootstrap not run | Run bootstrap profile; set `HF_TOKEN` |
| Settings → Redownload fails or produces an inconsistent corpus | Two corpus syncs ran concurrently, contending for the same rows during the rebuild | Sync corpora one at a time, or re-run all of them at once with `docker compose --profile bootstrap run --rm bootstrap` |
| Report `failed`, subprocess killed | Out of Memory | Lower `WORKER_MAX_CONCURRENT`, increase Docker VM RAM |
| `port is already allocated` | Port conflict | Change `CTI_PORT` |
| Warning: `listening on 0.0.0.0:8000` | Normal in container | Ignore; `CTI_BIND` controls external exposure |

## Verifying an image

`scripts/docker_smoke.sh` builds the images, starts `app` (the `api` target)
and `worker` (the `worker` target), and checks: compose validity, health, the
web UI is served, uid 1001, read-only root, writable volumes, the symlinks, the
Python imports, `google-re2` availability (ADR-0049 — most Stage 2 regexes run in guaranteed linear time; 7 of 19 sub-patterns use lookaround RE2 can't parse and stay on stdlib `re`, verified not exploitable), Chromium present and **launching sandboxed** in the `app` container (the check that proves the seccomp profile is applied), the PostgreSQL job store, and that an idle `worker` is listed by the queue status. Since #1067 the import check is split per target: the API runtime (fastapi, uvicorn, psycopg, magic, playwright, stix2validator, …) is imported in `app`, and the ML stack (torch, sentence-transformers, transformers, gliner) in `worker` — with a check that the `api` image carries no torch at all.

```bash
make docker-smoke                        # = bash scripts/docker_smoke.sh
bash scripts/docker_smoke.sh --no-build  # reuse the image you already built
bash scripts/docker_smoke.sh --job       # also upload tests/fixtures/sample_report.txt, wait for the job and check its stages
bash scripts/docker_smoke.sh --keep      # leave the stack running afterwards
bash scripts/docker_smoke.sh --clean     # docker compose down -v afterwards (DELETES the smoke project's volumes)
```

The smoke runs in a Compose project of its own, `ctiparsor-smoke`, not in your install's; the `COMPOSE_PROJECT_NAME` of `.env` is ignored. If your shell exports another one (the restore procedure above does), the smoke exits 2: it would start that project's `app` and `worker` on the image under test, which migrates its database, write a report into it with `--job`, and stop it at the end. To test an install on purpose, set `SMOKE_ALLOW_PROJECT` to its name as well, as `scripts/check_offline_bundle_docker.sh` does for a restored offline install. `--clean` and `--backup-restore` run only on `ctiparsor-smoke`, allowed project or not: `--clean` deletes the project's volumes, and `--backup-restore` writes a test report into it.

`--job` runs the whole pipeline, LLM stage included, with whatever `.env` configures — on a paid provider it costs one small report. It then reads the job's stage report and fails if a stage failed, or if a stage in `SMOKE_REQUIRED_STAGES` (default `2c 2d 2e 3`) did not run; a stage the configuration turned off is accepted. Set the variable to the stages your `.env` can run: without an LLM, `SMOKE_REQUIRED_STAGES="2c 2d 2e"`. CI runs the build and the non-job checks on every push.

## See also

- [docs/deployment.md](deployment.md) — bind address, what "no authentication" means, nginx, systemd
- [SECURITY.md](../SECURITY.md) — threat model
- [ADR-0044](adr/0044-container-images.md) — why one image and no database container; the hardening findings
- [ADR-0047](adr/0047-publish-image-to-ghcr.md) — the GHCR publish pipeline
- [docs/operations.md](operations.md) — what to watch on a running install, and what each signal does not say
- [ADR-0048](adr/0048-queue-status-endpoint.md) — the queue-status endpoint
- [ADR-0054](adr/0054-full-docker-installation.md) — Docker-only install/dev/air-gap, and why `setup.sh` shrank
- [ADR-0040](adr/0040-offline-installation-bundle.md) — the original (superseded) air-gap bundle mechanism
