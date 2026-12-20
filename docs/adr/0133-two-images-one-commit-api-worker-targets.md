# ADR-0133: Two images, one commit — `api` and `worker` targets of one Dockerfile

**Status:** Accepted (2026-12-19; feature #1067, sous-tâche #1061-f — delivered on main: one Dockerfile with `api`/`worker` targets, `CTI_WORKER_IMAGE`, `requirements-api.lock.txt`, `tests/test_issue_1067.py`)
**Date:** 2026-12-17
**Deciders:** maintainer
**Amends:** [ADR-0044](0044-container-images.md) ("one hardened application image"),
[ADR-0047](0047-publish-image-to-ghcr.md) (publishes one image)
**Relates to:** ADR-0029 (URL capture stays in the API container for now),
ADR-0046 (worker container), ADR-0080 (hash-locked installs), ADR-0054 (dev image),
issue #1067

## Context

ADR-0044 shipped one image, `ctiparsor:local` (4.61 GB measured in
`docs/docker.md`), and the same image served `app`, `worker` and `bootstrap`
through compose's `x-app-image` anchor. #1067 measured what each role actually
uses:

- the **worker / bootstrap** never touch Chromium + Playwright (~0.94 GB) or
  `frontend/dist` — the URL capture happens in the API before enqueueing
  (`api/routes/ingest.py`, ADR-0029);
- the **app** (`CTIPARSOR_ROLE=api`) never loads a model — its pipeline imports
  stay lazy (`pipeline/orchestrator.py`) — yet it carried the whole ML venv
  (torch +cpu, transformers, gliner, spaCy);
- `COPY . /app/` shipped `evaluation/`, `fuzz/` and the rest of the checkout
  into the runtime layers.

The split's risk is the one ADR-0044's "one image" was implicitly answering:
**two images can drift** — different code, different dependency versions on the
same deployment. The job store (ADR-0045) is shared, so an `app` and a `worker`
built from different commits would read each other's rows with the other's
schema expectations.

## Decision

**One Dockerfile, two targets, always built from the same commit.**

```
Dockerfile
  ui          node:26-bookworm-slim        npm run build            → /ui/dist
  builddeps   python:3.14-slim-bookworm    build headers            (shared)
  venv-full   builddeps                    torch lock + requirements.lock.txt   → /opt/venv
  venv-api    builddeps                    requirements-api.lock.txt            → /opt/venv
  runtime-base python:3.14-slim-bookworm   apt runtime, user 1001   (shared)
  app-code    runtime-base                 api/ pipeline/ models/ scripts/ docker/
                                            contract/ requirements/ main.py …
  api         app-code + venv-api + run_api.py + frontend/dist + Chromium (/ms-playwright)
              EXPOSE 8000, HEALTHCHECK /api/health, CMD serve
  worker      app-code + venv-full + tesseract/poppler
              no frontend/dist, no /ms-playwright, no EXPOSE, CMD worker
  dev         worker + requirements-ci.lock.txt (never shipped)
  (default target: api)
```

- **The api target** gets the *light* venv: `requirements-api.txt`
  (`-r requirements.txt` + `playwright`, because the URL tab runs in the API
  container while ADR-0029 keeps it there), resolved by the `make lock` uv
  pipeline into `requirements-api.lock.txt`, **constrained by
  `requirements.lock.txt`**, so every package the two images share is pinned to
  the *same* version in both locks. Installed with `--require-hashes --no-deps`
  like the others (ADR-0080).
- **The worker target** gets the *full* venv (`requirements.lock.txt` +
  `requirements-torch.lock.txt`), OCR and poppler. It ships no `run_api.py`,
  no `frontend/dist`, no `/ms-playwright`; the entrypoint refuses `serve` there.
- **compose.yaml**: `app` → `target: api` (`CTI_IMAGE`, default `ctiparsor:local`),
  `worker` and `bootstrap` → `target: worker` (`CTI_WORKER_IMAGE`, default
  `ctiparsor:worker`), `dev` → `target: dev` (unchanged). The `x-app-hardening`
  block (read_only, `cap_drop: [ALL]`, no-new-privileges, the Chromium seccomp
  profile, tmpfs, pids limit) applies to both targets unchanged.
- **CI builds both from the same commit** (`container-image`, `--target api`
  and `--target worker` into two OCI archives, both smoke-tested via the one
  compose stack), and `publish-image` pushes them as two GHCR packages:
  `ghcr.io/<repo>` (api — the name `release.yml` versions, so
  `scripts/release_files.sh` is untouched) and `ghcr.io/<repo>-worker`, both
  tagged `sha-<full sha>` and `latest`, each with its own SBOM and attestations.
  `release.yml` gives the worker digest the same `X.Y.Z` / `X.Y` names.
- `.dockerignore` drops `evaluation/`, `fuzz/`, `.codex/`, and the Dockerfile
  copies explicit paths instead of `COPY . /app/`, so the runtime layers hold
  only what the code reads at runtime.

## Why this covers the divergence risk (the ADR-0044 amendment)

- **Same commit, one build job:** `container-image` builds both targets from
  the checked-out commit in one job, and the smoke test runs the stack on the
  two loaded images. There is no path that publishes an `api` image and a
  `worker` image from different commits: `publish-image` pushes exactly the
  archives `container-image` tested, and both archives carry
  `GIT_REV=<same sha>` in their labels.
- **Same dependency versions:** `requirements-api.lock.txt` is resolved *under*
  `requirements.lock.txt` (`-c`), so the api venv is a strict subset of the
  worker venv's pins — verified by `tests/test_issue_1067.py`. A lock change
  regenerates both from the same ranges in one `make lock` run.
- **Digest pinning at the deployment edge:** a release's `.env` pins both
  images by digest (`CTI_IMAGE`, `CTI_WORKER_IMAGE`), so an operator can never
  pull an api image of one commit beside a worker image of another.

## Options considered

- **One image, two entrypoints (status quo)** — rejected: it is the 4.61 GB
  image, and it puts Chromium in the worker and the ML venv in the API.
- **Two Dockerfiles** — rejected: the shared layers (base, apt, app code) would
  be built twice and could drift; one file with `--target` keeps the common
  layers literally common.
- **Worker venv without fastapi/uvicorn** — not done: `api/queue_loop.py`
  imports `api.routes.jobs` (sweep/retention) at runtime, which imports
  FastAPI; the full lock already carries it. The worker image simply never
  starts the server (no `run_api.py`, no `EXPOSE`, `CMD worker`, entrypoint
  guard).
- **Moving the URL capture into the worker now** — deferred: that is the
  ADR-0029 follow-up (its own issue); until then the api target keeps Chromium
  and the `playwright` driver, and the worker keeps neither.

## Consequences

- `docs/docker.md` documents the two images, their measured sizes, and
  `CTI_WORKER_IMAGE`; the smoke test runs the stack on both targets.
- The air-gap bundle (`scripts/package_offline_docker.sh`) builds `app` **and**
  `worker` (`docker compose build app worker`), and its image list
  (`offline_bundle_images`, from `docker compose config --images`) already
  carried the worker image: the bundle ships both CTIParsor images.
- `scripts/lock.sh` regenerates `requirements-api.lock.txt` in `make lock` with
  the same uv pipeline as the full lock, constrained by `requirements.lock.txt`
  (`-c`), so the two targets keep the same versions of every shared package;
  `requirements-api.txt` documents this. Reproducing the committed lock with
  exactly that pipeline yields a byte-identical file.
- `scripts/docker_smoke.sh` builds both targets and splits its import check:
  the API runtime in `app` (plus a check that the api image carries no torch),
  the ML stack (torch, sentence-transformers, transformers, gliner) in `worker`.
- The Makefile's `docker-build` and `update-deps` build `app worker`;
  `.env.example` documents `CTI_IMAGE` and `CTI_WORKER_IMAGE` (the contract
  recorded the new variable); the OpenCTI qualification pins the worker image of
  the same commit (`ghcr.io/<repo>-worker:sha-<sha>`) beside the api image and
  `scripts/check_opencti_candidate.sh` accepts `--worker-image`, resolves it
  to its digest, checks its commit label matches the api image's, and writes
  `CTI_WORKER_IMAGE` into the candidate's compose env so
  `up --no-build --pull never app worker` runs both.

## Files

- `Dockerfile` (multi-target), `.dockerignore`, `compose.yaml`, `docker/entrypoint.sh`
- `requirements/requirements-api.txt`, `requirements/requirements-api.lock.txt`
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `.github/workflows/opencti-qualification.yml`
- `Makefile`, `.env.example`, `contract/config.json` (the new `CTI_WORKER_IMAGE`
  variable, recorded by `make contract`)
- `scripts/docker_smoke.sh`, `scripts/check_opencti_candidate.sh`,
  `scripts/lock.sh`, `scripts/package_offline_docker.sh`
- `tests/test_issue_1067.py`, `tests/test_opencti_expectations.py`,
  `docs/docker.md`, this ADR
