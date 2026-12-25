# syntax=docker/dockerfile:1.7

# One Dockerfile, two runtime targets (#1067, amending ADR-0044 — see ADR-0133):
#
#   api     the API + web UI + URL-capture Chromium: the LIGHT venv
#           (requirements-api.lock.txt), frontend/dist, /ms-playwright
#   worker  the pipeline: the FULL venv (requirements.lock.txt +
#           requirements-torch.lock.txt), tesseract/poppler, NO frontend/dist,
#           NO /ms-playwright, no API port
#
# Both are built from the same commit (CI builds both, ADR-0133), share the
# layers below (base image, build deps, runtime packages, application code) and
# differ only in the venv, the OS packages and the few files their role needs.
# Build one of them with `docker buildx build --target api|worker .` or through
# compose.yaml (app -> api, worker/bootstrap -> worker, dev -> dev).
#
# Base images are pinned by digest, like compose.yaml's: a tag can be re-pushed,
# a digest cannot. Dependabot (.github/dependabot.yml) proposes new digests.

ARG NODE_IMAGE="node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e"
ARG PY_IMAGE="python:3.14-slim-bookworm@sha256:b295aff0442bf828c71e01c8e6f4eab2076635fd84acc31099132efda6baffb7"
ARG INSTALL_CAPTURE="true"
ARG GIT_REV=""
ARG APP_UID="1001"
ARG APP_GID="1001"

# ── Stage 1: build the React frontend ─────────────────────────────────────────
FROM ${NODE_IMAGE} AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ── Stage 2: build-time OS dependencies, shared by the two virtualenvs ────────
# Python 3.14 (ADR-0079).  libssl-dev: yara-python 4.5.4 publishes no wheel for
# 3.14, so pip compiles it here, and without the OpenSSL headers that build
# silently leaves out the `hash` module and PE signature parsing; the Stage 4
# YARA gate would then refuse rules OpenCTI accepts.
FROM ${PY_IMAGE} AS builddeps
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libxml2-dev libxslt1-dev libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

# ── Stage 3: the FULL virtualenv (the `worker` target) ────────────────────────
FROM builddeps AS venv-full
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /build
# The exact versions CI tested (`make lock`): requirements/*.txt hold the ranges,
# requirements.lock.txt the resolution of requirements-full.txt, playwright and
# google-re2 included, with torch pinned to its +cpu build, so no CUDA wheel (about 2.2 GB
# of nvidia_* packages this CPU image would never use) is ever pulled in.
# --require-hashes (ADR-0080): every file pip downloads must match the sha256
# the lock recorded, so a re-uploaded or tampered release fails the build.
# Two indexes, never mixed: torch alone from the PyTorch index (its own lock,
# --no-deps), then everything else from PyPI only — the PyTorch index re-hosts
# common packages under PyPI's names, with other bytes.  --no-deps: the lock is
# the whole closure, and it lets diskcache stay out (pySigma declares it, only
# its ATT&CK data cache imports it — scripts/lock.sh).  No pip upgrade first:
# the pip this Python bundles is current (26.2.2 with 3.14.10), and an upgrade
# would be the one download without a hash.
# Playwright goes at the end: the worker never captures a URL, and its driver
# embeds a whole Node.js.  So does pip, which nothing calls at runtime.
COPY requirements/requirements.lock.txt requirements/requirements-torch.lock.txt ./
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --require-hashes --no-deps --index-url https://download.pytorch.org/whl/cpu \
        -r requirements-torch.lock.txt \
    && pip install --require-hashes --no-deps -r requirements.lock.txt \
    && pip uninstall -y -q playwright pip

# ── Stage 4: the LIGHT virtualenv (the `api` target) ─────────────────────────
# requirements-api.txt is the light runtime (the API: fastapi/uvicorn/psycopg/
# stix2/yara-python…) plus Playwright's driver for the URL tab.  No ML stack:
# with CTIPARSOR_ROLE=api the app never loads a model, its pipeline imports stay
# lazy (pipeline/orchestrator.py).  The lock is resolved under
# requirements.lock.txt, so both targets pin the same versions of every shared
# package (ADR-0133), and it is installed by hash like the others (ADR-0080).
FROM builddeps AS venv-api
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /build
COPY requirements/requirements-api.lock.txt ./
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --require-hashes --no-deps -r requirements-api.lock.txt \
    && pip uninstall -y -q pip

# ── Stage 5: runtime base, shared by `api` and `worker` ───────────────────────
FROM ${PY_IMAGE} AS runtime-base
ARG GIT_REV
ARG APP_UID
ARG APP_GID

LABEL org.opencontainers.image.title="CTIParsor" \
      org.opencontainers.image.description="CTI reports to STIX 2.1 - pipeline, web UI and API" \
      org.opencontainers.image.source="https://github.com/Stixaly/CTIParsor" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.revision="${GIT_REV}"

# API_HOST=0.0.0.0 is the container-internal bind; publishing the port to the
# host is the operator's decision in compose (default 127.0.0.1).
# PYTHONDONTWRITEBYTECODE + the compileall step below: the root filesystem is
# read-only at runtime.
# GIT_TERMINAL_PROMPT=0: corpus sync must fail fast instead of waiting for
# credentials.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH" \
    HOME=/home/ctiparsor \
    HF_HOME=/app/cache/hf \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    CTIPARSOR_GIT_REV="${GIT_REV}" \
    API_HOST=0.0.0.0 \
    API_PORT=8000 \
    GIT_TERMINAL_PROMPT=0 \
    MPLCONFIGDIR=/tmp/matplotlib \
    XDG_CACHE_HOME=/tmp/cache

# git for the corpus sync (Settings page and bootstrap);
# libmagic1 for python-magic (upload MIME check) — absent from slim images;
# no libre2 package needed: google-re2's wheel statically bundles the RE2
# library — verified via ldd, it links only libstdc++/libgcc_s, both already
# present in this base image (ADR-0049);
# tini reaps the Chromium and pipeline subprocesses.
# (OCR — tesseract and its language packs — and poppler are pipeline-only, so
# the `worker` target installs them itself, below; the API never OCRs: a
# captured or uploaded document is processed by the worker.)
# `apt-get upgrade` first (ADR-0078): the base image is pinned by digest, so
# the Debian security updates published since it was built (libpcre2, Grype
# 2026-10-04) reach this image only here, not when Dependabot next bumps it.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        ca-certificates git tini libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# CVE-2026-147483. Backport CPython's 3.14 fix only to the exact 3.14.11
# file. Remove the download and replacement when the base ships the fix.
ADD --checksum=sha256:3b84db73b3554288c19dde9d73df2fb92803e68af6b4357e99c70ed4097aa44a https://raw.githubusercontent.com/python/cpython/03cc8bb1ea4d62d069124cebba437e2c7145021c/Lib/http/client.py /tmp/http-client.py
RUN /usr/local/bin/python -B - <<'PY'
import hashlib
import io
import sys
import sysconfig
from pathlib import Path

patch = Path("/tmp/http-client.py")
if sys.version_info[:3] == (3, 14, 11):
    client = Path(sysconfig.get_path("stdlib")) / "http" / "client.py"
    original = "922e97c46c5aa11c8e740b04fa6067a70387e990515f2eede82f9ba4463b8efd"
    if hashlib.sha256(client.read_bytes()).hexdigest() != original:
        raise SystemExit("Unexpected CPython 3.14.11 http.client source")
    client.write_bytes(patch.read_bytes())
    for cached in (client.parent / "__pycache__").glob("client.*.pyc"):
        cached.unlink()
patch.unlink()

# Check the actual runtime on every update, including newer base images.
from http.client import HTTPException, HTTPResponse

class Socket:
    def __init__(self, lengths):
        self.headers = b"".join(b"Content-Length: " + value + b"\r\n" for value in lengths)

    def makefile(self, mode):
        return io.BytesIO(b"HTTP/1.1 200 OK\r\n" + self.headers + b"\r\nx")

for lengths in [(b"1",), (b"1", b"1"), (b"1, 1",)]:
    with HTTPResponse(Socket(lengths)) as response:
        response.begin()
        if response.length != 1 or response.read() != b"x":
            raise SystemExit("Valid Content-Length rejected")
for lengths in [(b"1", b"2"), (b"1, 2",)]:
    with HTTPResponse(Socket(lengths)) as response:
        try:
            response.begin()
        except HTTPException:
            continue
        raise SystemExit("Conflicting Content-Length accepted")
PY

# The base image's own pip (/usr/local) is never used: the application runs
# from /opt/venv, which ships without pip.  Left in place it ships the
# known vulnerabilities of an old pip (six, Grype 2026-10-04).  The system
# interpreter is named explicitly: PATH puts the venv first.
RUN /usr/local/bin/python -m pip uninstall -y -q pip

RUN groupadd --gid "${APP_GID}" ctiparsor && \
    useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home \
            --home-dir /home/ctiparsor --shell /usr/sbin/nologin ctiparsor

FROM runtime-base AS app-code

# ── Stage 6: the application code, shared by `api` and `worker` ───────────────
# Not `COPY . /app/` any more (#1067): only what the code reads at runtime, so
# evaluation/, fuzz/, tests/, docs/ and the rest of the checkout never enter an
# image layer (.dockerignore keeps them out of the build context too).
WORKDIR /app
# root-owned on purpose: the application must not be able to rewrite its own code
COPY api/ api/
COPY pipeline/ pipeline/
COPY models/ models/
COPY scripts/ scripts/
COPY docker/ docker/
COPY contract/ contract/
COPY requirements/ requirements/
COPY main.py detection_corpora.yaml pyproject.toml ./
# the licences of the files copied into the image ask for attribution to travel
# with them (the CC BY-SA icons, MITRE's data)
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md TRADEMARKS.md ./
COPY LICENSES/ LICENSES/

RUN install -m 0755 /app/docker/entrypoint.sh /usr/local/bin/entrypoint.sh \
    && mkdir -p /app/state /app/cache \
    # a named volume mounted on an empty path copies the owner from the image,
    # so this chown is what makes the volume writable by the app user
    && chown "${APP_UID}:${APP_GID}" /app/state /app/cache \
    && ln -s /app/state/uploads /app/uploads \
    && ln -s /app/state/output /app/output \
    && ln -s /app/state/backups /app/db_backups \
    && ln -s /app/cache/corpora /app/corpora \
    && ln -s /app/state/detection_corpora.local.yaml /app/detection_corpora.local.yaml \
    && /usr/local/bin/python -m compileall -q /app/api /app/pipeline /app/models /app/scripts /app/main.py

# ── Target `api`: the API, the web UI and the URL-capture Chromium ─────────────
FROM app-code AS api
COPY --from=venv-api /opt/venv /opt/venv
COPY run_api.py ./
COPY --from=ui /ui/dist /app/frontend/dist

# libatomic1: Playwright's driver embeds Node.js, whose 26.x binary (Playwright
# 1.65) links libatomic.so.1, which the slim image lacks.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Chromium and its system libraries, for the URL tab (ADR-0029).  Installed
# as root at build time; the browser runs as ctiparsor with its sandbox ON,
# which needs the seccomp profile shipped in docker/ (see compose.yaml).
# --build-arg INSTALL_CAPTURE=false gives a smaller image whose URL tab
# answers 503 - the File and Paste tabs are unaffected.
# --only-shell: captures launch headless, which runs the headless shell; the
# full Chrome for Testing build bundles Google's Widevine module, whose licence
# forbids redistributing it (THIRD_PARTY_NOTICES.md).
# --with-deps also installs a virtual X server, which only a windowed browser
# needs: it goes, and takes Mesa's drivers and LLVM with it.
ARG INSTALL_CAPTURE
RUN if [ "${INSTALL_CAPTURE}" = "true" ]; then \
        python -m playwright install --with-deps --only-shell chromium \
        && chmod -R a+rX /ms-playwright \
        && apt-get purge -y --auto-remove xvfb xfonts-scalable \
        && rm -rf /var/lib/apt/lists/*; \
    fi

# The STIX 2.1 JSON schemas Stage 5 validates against, into stix2-validator's
# package directory: its wheel ships without them, and at runtime the
# filesystem is read-only.  From the repository's own copy
# (pipeline/data/stix2_json_schemas/): nothing is downloaded, and the build
# fails if they do not land (ADR-0069, amendment of 2026-10-10).
RUN python -c "import sys; from pipeline.stage5_validation import install_schemas; sys.exit(0 if install_schemas() else 1)"

# Last root step: no package manager, Perl, account tool or setuid program.
RUN sh /app/docker/harden.sh

USER ctiparsor
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"]
ENTRYPOINT ["tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["serve"]

# ── Target `worker`: the pipeline, no UI, no Chromium ─────────────────────────
# Everything the queue loop and the pipeline subprocesses need: the FULL venv,
# OCR (tesseract + the language packs OCR_LANG names, or auto picks —
# pipeline/stage1_ingestion.py) and poppler (PDF -> images for scanned PDFs).
# Packs, bookworm names: French, Ukrainian, Polish, Russian (the first set);
# Chinese simplified and traditional, Hindi, Spanish, Arabic, Bengali,
# Portuguese, Urdu, Indonesian, German, Japanese, Korean, Turkish, Vietnamese,
# Italian, Persian, Hebrew, Thai.
# No frontend/dist, no /ms-playwright, no EXPOSE: this image never serves the
# API (the entrypoint refuses `serve` without run_api.py) and never captures a
# URL — the API captures before enqueueing (api/routes/ingest.py, ADR-0029;
# moving the capture here is the ADR-0029 follow-up).
FROM app-code AS worker
COPY --from=venv-full /opt/venv /opt/venv
RUN apt-get update && apt-get install -y --no-install-recommends \
        tesseract-ocr poppler-utils \
        tesseract-ocr-fra tesseract-ocr-ukr tesseract-ocr-pol tesseract-ocr-rus \
        tesseract-ocr-chi-sim tesseract-ocr-chi-tra tesseract-ocr-hin \
        tesseract-ocr-spa tesseract-ocr-ara tesseract-ocr-ben tesseract-ocr-por \
        tesseract-ocr-urd tesseract-ocr-ind tesseract-ocr-deu tesseract-ocr-jpn \
        tesseract-ocr-kor tesseract-ocr-tur tesseract-ocr-vie tesseract-ocr-ita \
        tesseract-ocr-fas tesseract-ocr-heb tesseract-ocr-tha \
    && rm -rf /var/lib/apt/lists/*

RUN python -c "import sys; from pipeline.stage5_validation import install_schemas; sys.exit(0 if install_schemas() else 1)"

# Last root step: no package manager, Perl, account tool or setuid program.
RUN sh /app/docker/harden.sh

USER ctiparsor
ENTRYPOINT ["tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["worker"]

# ── Stage: development image (the compose `dev` service) ──────────────────────
# The worker image plus the lint, type-check, coverage and audit tools CI
# installs (requirements/requirements-ci.lock.txt, by hash; what the runtime already has is
# the same version and is left alone), so every check in CONTRIBUTING.md runs
# in `dev`.
# Never shipped: built only when asked for by name (`--target dev`).
FROM worker AS dev
USER root
# pip is not in the worker image: this one comes with Python itself.  The API
# lock brings back Playwright, which the tests import; the rest of it is there.
RUN python -m ensurepip --default-pip && pip install --no-cache-dir --require-hashes --no-deps \
        -r /app/requirements/requirements-api.lock.txt \
    && pip install --no-cache-dir --require-hashes --no-deps -r /app/requirements/requirements-ci.lock.txt
USER ctiparsor
# It runs one-shot commands, not the API the inherited check polls.
HEALTHCHECK NONE

# ── Default target: the `api` image ───────────────────────────────────────────
# A build without --target produces the LAST stage.  Ending on `api` keeps
# `docker build .` and compose's `app` service on the image the web UI and the
# API need; BuildKit skips the `worker` and `dev` stages unless they are the
# target.
FROM api
