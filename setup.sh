#!/usr/bin/env bash
# =============================================================================
# CTIParsor — Environment preparation
#
# Docker is the only supported way to install, develop and run CTIParsor
# (ADR-0054). This script does not build, download or start anything — it
# prepares the files Docker Compose needs (.env, the DB-password secret) and
# checks Docker itself is present, then prints the next commands for you to
# run. Everything else (Python/Node dependencies, NLP models, MITRE data,
# detection corpora, the frontend build) happens inside containers:
#
#   docker compose pull       # the release's image (CTI_IMAGE in .env, README)
#   docker compose build      # or the image from this source tree
#   docker compose up -d                                   # app, worker, postgres, capture-proxy
#   docker compose --profile bootstrap run --rm bootstrap   # models, corpora, rule store
#
# Usage:
#   bash setup.sh                    # prepare .env + secrets, check Docker
#   bash setup.sh --https            # configure built-in Nginx TLS proxy (Option C)
#   bash setup.sh --offline=DIR      # air-gapped install from a bundle built
#                                     # by scripts/package_offline_docker.sh
#                                     # The bundle's origin must be proven: OFFLINE_ALLOWED_SIGNERS,
#                                     # OFFLINE_BUNDLE_DIGEST or OFFLINE_ALLOW_UNVERIFIED=1
#                                     # (docs/deployment.md, Air-gapped hosts)
#                                     # (ADR-0054, supersedes ADR-0040)
#                                     # OFFLINE_FORCE_RESTORE=1 restores over the reports
#                                     # already in the database, which it erases
# =============================================================================

set -e

# ── Colour helpers ──────────────────────────────────────────────────────────
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'
CYAN='\033[0;36m';  BLUE='\033[0;34m';  MAGENTA='\033[0;35m'; NC='\033[0m'

ok()   { echo -e "  ${GREEN}✔${NC}  $*"; }
warn() { echo -e "  ${YELLOW}⚠${NC}  $*"; }
info() { echo -e "  ${CYAN}→${NC}  $*"; }
err()  { echo -e "  ${RED}✖${NC}  $*"; }
sep()  { echo -e "${BLUE}────────────────────────────────────────────────────${NC}"; }
hdr()  { sep; echo -e "${CYAN}  $*${NC}"; sep; }

# Ask a yes/no question, falling back to *default* when there is no terminal.
#
# `read` returns non-zero at EOF, and with `set -e` that kills the whole script
# mid-run -- everything after the prompt silently never happens. Worse, when
# setup.sh is itself piped into bash, `read` consumes the script's NEXT LINE as
# the answer, so the reply becomes a stray line of shell and the step is
# skipped. Both failures are silent, which is how a fresh install used to end
# up with no detection corpora.
ask() {
    local __var="$1" __default="$2" __reply=""
    if [ -t 0 ]; then
        read -r -p "  > " __reply || __reply=""
    else
        echo "  >  (no terminal — using the default: ${__default})"
    fi
    printf -v "$__var" '%s' "${__reply:-$__default}"
}

# Value of KEY in .env: the last `KEY=` line, without a trailing \r, and with one
# pair of matching quotes removed when the value is quoted. A .env saved with
# Windows line endings (CRLF) would otherwise keep the \r: an empty
# CTI_DB_PASSWORD would look set, and the secret file would get a stray \r.
# The quote removal is the same read the Makefile's .secrets/db_password target
# does, so a quoted CTI_DB_PASSWORD writes the same secret from both paths
# (#1217; #894 for the never-sourced read).
env_value() {
    local value
    value=$(grep -E "^$1=" .env | tail -1 | cut -d'=' -f2- | tr -d '\r')
    case "$value" in
        \"*\") value=${value#\"}; value=${value%\"} ;;
        \'*\') value=${value#\'}; value=${value%\'} ;;
    esac
    printf '%s' "$value"
}

# ── Flags ───────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OFFLINE_DIR=""
HTTPS_MODE=false
for arg in "$@"; do
  case $arg in
    --https)      HTTPS_MODE=true ;;
    --offline=*)  OFFLINE_DIR="${arg#--offline=}" ;;
    *)
        err "Unknown option: $arg"
        echo "  See the usage comment at the top of this script."
        exit 2
        ;;
  esac
done

if [ "$HTTPS_MODE" = true ] && [ -n "$OFFLINE_DIR" ]; then
    err "Cannot combine --https and --offline."
    echo "  Run 'bash setup.sh --offline=DIR' first, then 'bash setup.sh --https'."
    exit 2
fi

echo ""
sep
echo -e "${CYAN}   CTIParsor — Environment Preparation${NC}"
sep
echo ""

# ── Environment detection ───────────────────────────────────────────────────
# Still relevant in a Docker-only world: Docker Desktop's WSL2 backend reads
# the build context (this repo) from wherever it sits, and a repo on the
# Windows-side filesystem pays the same /mnt/ 9p-bridge tax for the build
# context upload that ADR-0037 measured for SQLite page faults — not fatal
# (it's a one-time, cached build), but worth flagging.
IS_WSL=false; WSL_VERSION=""; DISTRO_NAME=""

if grep -qiE "microsoft|wsl" /proc/version 2>/dev/null || \
   grep -qiE "microsoft|wsl" /proc/sys/kernel/osrelease 2>/dev/null || \
   [ -n "${WSL_DISTRO_NAME:-}" ]; then
    IS_WSL=true
    if uname -r 2>/dev/null | grep -qi "WSL2\|wsl2" || [ -n "${WSL_DISTRO_NAME:-}" ]; then
        WSL_VERSION="WSL2"
    else
        WSL_VERSION="WSL1"
    fi
fi

[ -f /etc/os-release ] && DISTRO_NAME=$(. /etc/os-release && echo "${PRETTY_NAME:-$NAME}")

if [ "$IS_WSL" = true ]; then
    echo -e "  ${MAGENTA}🖥  ${WSL_VERSION}${NC}${DISTRO_NAME:+ — ${DISTRO_NAME}}"
    CURRENT_PATH=$(pwd)
    if echo "$CURRENT_PATH" | grep -q "^/mnt/"; then
        warn "Working from the Windows filesystem (${CURRENT_PATH})."
        echo "     The Docker build context upload is slower from /mnt/. For best"
        echo "     speed (and for 'docker compose run --rm dev ...' live-editing),"
        echo "     copy the repo to the Linux filesystem:"
        echo -e "     ${CYAN}cp -r . ~/ctiparsor && cd ~/ctiparsor${NC}"
    else
        ok "Project on Linux filesystem — optimal performance."
    fi
    [ "$WSL_VERSION" = "WSL1" ] && warn "WSL1 detected — Docker Desktop needs WSL2."
else
    echo -e "  ${GREEN}🐧  Native Linux${NC}${DISTRO_NAME:+ — ${DISTRO_NAME}}"
fi
echo ""

# =============================================================================
# [1/3]  DOCKER
# =============================================================================
hdr "[1/3]  DOCKER"

DOCKER_OK=true
COMPOSE_CMD=""
if [ "$HTTPS_MODE" = true ] && [ "${SETUP_HTTPS_SKIP_DOCKER_CHECK:-0}" = "1" ]; then
    info "Skipping Docker check (SETUP_HTTPS_SKIP_DOCKER_CHECK=1)"
else
    if ! command -v docker >/dev/null 2>&1; then
        err "docker is not on PATH."
        echo "     Install Docker Desktop (Windows/Mac) or docker-ce (Linux):"
        echo -e "     ${CYAN}https://docs.docker.com/engine/install/${NC}"
        DOCKER_OK=false
    elif ! docker info >/dev/null 2>&1; then
        err "docker is installed but the daemon is not reachable."
        echo "     Start Docker Desktop, or on Linux: sudo systemctl start docker"
        echo "     (and make sure your user is in the 'docker' group, or run with sudo)"
        DOCKER_OK=false
    else
        ok "docker: $(docker --version)"
    fi

    if [ "$DOCKER_OK" = true ]; then
        if docker compose version >/dev/null 2>&1; then
            COMPOSE_CMD="docker compose"
            ok "docker compose: $(docker compose version --short 2>/dev/null || echo 'plugin present')"
        elif command -v docker-compose >/dev/null 2>&1; then
            if [ -n "$OFFLINE_DIR" ]; then
                # The restore (scripts/offline_lib_docker.sh) runs `docker compose`
                # itself, as every bundle script requires: with only this binary,
                # postgres started, then the restore waited 90 s for a health status
                # it could not read and blamed postgres.
                err "--offline needs the 'docker compose' plugin (Compose v2.24+): the restore runs it,"
                echo "     and only the standalone docker-compose binary is installed."
                exit 1
            fi
            COMPOSE_CMD="docker-compose"
            warn "Using the standalone docker-compose binary — the 'docker compose'"
            echo "     plugin (v2.24+) is what this repo's docs assume; consider upgrading."
        else
            err "Neither 'docker compose' (plugin) nor 'docker-compose' (standalone) found."
            DOCKER_OK=false
        fi
    fi

    if [ "$DOCKER_OK" != true ]; then
        echo ""
        err "Docker is required — CTIParsor no longer supports a host (venv) install."
        echo "     See docs/docker.md, then re-run this script."
        exit 1
    fi
fi

# =============================================================================
# [2/3]  .env
# =============================================================================
echo ""
hdr "[2/3]  .env"

ENV_CREATED=false
if [ ! -f ".env" ]; then
    ENV_CREATED=true
    if [ -f ".env.example" ]; then
        cp .env.example .env
        ok ".env created from .env.example"
    else
        # No inline copy of the template here, deliberately.  The previous
        # fallback duplicated a handful of keys and then drifted: it knew
        # nothing of gemini, lmstudio, vllm, the vision stage or CVE
        # enrichment, and disagreed with the template on OLLAMA_MODEL.  A
        # missing .env.example means a broken checkout, so say that instead of
        # writing a config that looks complete and is not.
        warn ".env.example is missing — this checkout is incomplete."
        echo -e "  ${CYAN}git checkout .env.example${NC}   (or re-clone)"
        cat > .env << 'ENVEOF'
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=
ENVEOF
        warn ".env created with a minimal starter — restore .env.example for the rest"
    fi
    echo ""
    if [ -n "$OFFLINE_DIR" ]; then
        # Air-gapped: the hosted APIs are unreachable from this host, so the
        # hosted-provider examples would mislead. The restore below points .env at
        # the bundled Ollama model when the bundle carries one.
        echo -e "  ${CYAN}Air-gapped install:${NC} the restore below points .env at the bundled Ollama"
        echo "     model when the bundle carries one. Otherwise set a self-hosted provider in"
        echo "     .env: LLM_PROVIDER=ollama, lmstudio or vllm (the hosted APIs are not reachable"
        echo "     from an air-gapped host)."
    else
        echo -e "  ${YELLOW}Set your LLM provider and key in .env${NC} (left empty, Stage 3 is skipped):"
        echo -e "     ${CYAN}nano .env${NC}"
        echo -e "     ${YELLOW}ANTHROPIC_API_KEY=sk-ant-...${NC}   ← Anthropic (default)"
        echo -e "     ${YELLOW}GEMINI_API_KEY=...${NC}             ← or Google Gemini"
        echo -e "     ${YELLOW}MISTRAL_API_KEY=...${NC}            ← or Mistral"
        echo -e "     ${YELLOW}LLM_PROVIDER=ollama${NC}            ← or local Ollama (docker compose --profile ollama up -d)"
        echo -e "     ${YELLOW}LLM_PROVIDER=lmstudio${NC}          ← or local LM Studio"
        echo -e "     ${YELLOW}LLM_PROVIDER=vllm${NC}              ← or local vLLM"
        echo ""
        echo -e "  ${CYAN}Optional:${NC}"
        echo -e "     ${YELLOW}VISION_PROVIDER=none${NC}           ← figures (Stage 1f) are read by default, with the LLM provider above if its model can see; none turns it off"
        echo -e "     ${YELLOW}CVE_ENRICHMENT=1${NC}               ← CVSS scores from CIRCL (off by default)"
    fi
else
    ok ".env already present"
    PROVIDER_VALUE=$(env_value LLM_PROVIDER)
    KEY_VALUE=$(env_value ANTHROPIC_API_KEY)
    if grep -qE "sk-ant-xxx|xxxx" .env 2>/dev/null; then
        warn "API key looks like the old placeholder: Stage 3 will fail on every report."
        echo -e "  ${RED}  nano .env  →  a real ANTHROPIC_API_KEY=sk-ant-..., or leave it empty${NC}"
    elif [ "${PROVIDER_VALUE:-anthropic}" = anthropic ] && [ -z "$KEY_VALUE" ]; then
        info "No LLM provider set: Stage 3 is skipped (set one in .env, section 1)"
    else
        ok "LLM provider: ${PROVIDER_VALUE:-anthropic}"
    fi
fi

# CTI_DB_PASSWORD, required by compose (compose.yaml's postgres service and
# every service that talks to it). Generate one if .env doesn't have it yet.
if grep -qE '^CTI_DB_PASSWORD=' .env 2>/dev/null && \
   [ -n "$(env_value CTI_DB_PASSWORD)" ]; then
    ok "CTI_DB_PASSWORD already set in .env"
else
    GENERATED_PW=$(openssl rand -hex 24 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    if grep -qE '^CTI_DB_PASSWORD=' .env 2>/dev/null; then
        sed -i "s/^CTI_DB_PASSWORD=.*/CTI_DB_PASSWORD=${GENERATED_PW}/" .env
    else
        printf '\nCTI_DB_PASSWORD=%s\n' "$GENERATED_PW" >> .env
    fi
    ok "CTI_DB_PASSWORD generated and written to .env"
fi
# .env holds the database password and the LLM API keys: owner only, on a new
# install as on an existing one.  Compose reads it as this user; the dev profile's
# container (uid 1001) gets the variables through env_file and does not read the
# file (PYTHON_DOTENV_DISABLED in compose.yaml).
chmod 600 .env

# =============================================================================
# [3/3]  DB PASSWORD SECRET
# =============================================================================
# Materializes CTI_DB_PASSWORD into .secrets/db_password, which compose.yaml
# bind-mounts into every service at /run/secrets/db_password (Docker secrets
# syntax refuses to attach to a read_only:true service via an environment-
# sourced value — see the comment on x-app-image in compose.yaml). Mirrors
# the Makefile's .secrets/db_password target so `make docker-up` and this
# script agree; re-run this script whenever CTI_DB_PASSWORD in .env changes.
echo ""
hdr "[3/3]  DB PASSWORD SECRET"

CTI_DB_PASSWORD_VALUE=$(env_value CTI_DB_PASSWORD)
# Rights (#271, #1217): the directory is 700, so no other local account can
# reach the secret, and the file is 644, so the containers can read it. A Compose
# file secret is a bind mount that keeps the host file's owner and mode: postgres
# reads it as uid 70 and app/worker as uid 1001, which share no group with the
# host user or with each other. A 600 file (#1299) made postgres fail at start on
# a native-Linux daemon ("/run/secrets/db_password: Permission denied"), caught by
# scripts/check_clean_install.sh on the 1.1.0 candidate. Keep 644 here and in the
# Makefile's .secrets/db_password target.
mkdir -p .secrets
chmod 700 .secrets
# One file per provider key, optional (docs/docker.md, "Keys in files"). Made here so
# that it is yours: Docker would create the missing mount source as root.
mkdir -p .secrets/env
[ ! -O .secrets/env ] || chmod 755 .secrets/env   # whatever the umask: the containers read it
printf '%s' "$CTI_DB_PASSWORD_VALUE" > .secrets/db_password
chmod 644 .secrets/db_password
ok ".secrets/db_password written"

# =============================================================================
# HTTPS PROXY SETUP (--https only, docs/deployment.md Option C)
# =============================================================================
if [ "$HTTPS_MODE" = true ]; then
    echo ""
    hdr "HTTPS PROXY SETUP (Option C)"

    # shellcheck source=scripts/setup_https.sh
    source "${SCRIPT_DIR}/scripts/setup_https.sh"
    setup_https_run "$COMPOSE_CMD"
    exit 0
fi

# =============================================================================
# AIR-GAP RESTORE (--offline=DIR only, ADR-0054)
# =============================================================================
# A bundle built by scripts/package_offline_docker.sh on a connected machine:
# a saved image tarball plus a populated-volume/pg_dump export of everything
# `bootstrap` would otherwise fetch over the network. Loading it here replaces
# the bootstrap step entirely -- see the printed summary at the end.
if [ -n "$OFFLINE_DIR" ]; then
    echo ""
    hdr "AIR-GAP RESTORE — $OFFLINE_DIR"

    # shellcheck source=scripts/offline_lib_docker.sh
    source scripts/offline_lib_docker.sh

    offline_validate_bundle "$OFFLINE_DIR"
    offline_docker_load_images "$OFFLINE_DIR"
    # BUNDLE_IMAGES (bundle.env, set by offline_validate_bundle) is a space-separated
    # list of references: splitting it into one argument per image is the point.
    # shellcheck disable=SC2086
    offline_write_compose_override $BUNDLE_IMAGES
    offline_docker_restore_volume "$OFFLINE_DIR" ctiparsor_cti-cache cti-cache.tar.gz required
    if [ -n "${BUNDLE_OLLAMA_MODEL:-}" ]; then
        offline_docker_restore_volume "$OFFLINE_DIR" ctiparsor_ollama-models ollama-models.tar.gz required
    fi

    info "Starting postgres to restore the database…"
    $COMPOSE_CMD up -d postgres
    offline_wait_postgres_healthy 90 || {
        err "postgres did not become healthy — check: $COMPOSE_CMD logs postgres"
        exit 1
    }
    offline_docker_restore_pg_dump "$OFFLINE_DIR"
    offline_write_env_hints "$ENV_CREATED"

    echo ""
    sep
    echo -e "${CYAN}   AIR-GAP INSTALL READY${NC}"
    sep
    offline_summary
    echo ""
    exit 0
fi

# =============================================================================
# SUMMARY
# =============================================================================
echo ""
sep
echo -e "${CYAN}   ENVIRONMENT READY${NC}"
sep
echo ""
echo "  Next steps:"
echo ""
echo -e "  ${YELLOW}1.${NC}  The image: a release's, by digest (CTI_IMAGE in .env, README quick start),"
echo -e "       ${CYAN}docker compose pull${NC}"
echo -e "       or built from this source tree (first time, or after a code change):"
echo -e "       ${CYAN}docker compose build${NC}          (or: make docker-build)"
echo ""
echo -e "  ${YELLOW}2.${NC}  Start the stack (API, worker, PostgreSQL, capture proxy):"
echo -e "       ${CYAN}docker compose up -d${NC}          (or: make docker-up)"
echo -e "       → http://127.0.0.1:8000"
echo ""
echo -e "  ${YELLOW}3.${NC}  One-time: NLP models, detection corpora, rule store (about 6 min):"
echo -e "       ${CYAN}docker compose --profile bootstrap run --rm bootstrap${NC}"
echo -e "       (or: make docker-bootstrap)"
echo ""
echo -e "  ${YELLOW}4.${NC}  From a clone: the test suite (builds the dev image the first time):"
echo -e "       ${CYAN}docker compose run --rm dev pytest tests/ -v${NC}"
echo -e "       (or: make docker-test)"
echo ""
echo -e "  ${YELLOW}5.${NC}  From a clone: process a report from the CLI (dev image; drop files into input/ first):"
echo -e "       ${CYAN}make run-dir${NC}                  (or: make run — the bundled sample report)"
echo ""
echo -e "  ${YELLOW}6.${NC}  Frontend hot-reload (UI development):"
echo -e "       ${CYAN}docker compose --profile dev up frontend-dev${NC}  → http://localhost:5173"
echo ""
echo "  Full guide: docs/docker.md — architecture: docs/architecture.md"
echo ""
