#!/usr/bin/env bash
# CTIParsor Docker smoke test
#
# Verifies:
#   - compose file validity
#   - image build (unless --no-build)
#   - container startup and health
#   - API health endpoint
#   - web UI served (React build present)
#   - runs as non-root (uid 1001)
#   - root filesystem is read-only
#   - state and cache volumes are writable
#   - symlinks resolve into the volumes
#   - an idle worker container listed by GET /api/queue/status (ADR-0094 item 7)
#   - Python imports: the API runtime in `app` (magic, playwright,
#     stix2validator, fastapi, uvicorn, psycopg, ... — no ML stack, #1067) and
#     the ML stack in `worker` (torch, sentence_transformers, transformers, gliner)
#   - google-re2 availability (warn if missing; ADR-0049)
#   - Chromium present
#   - Chromium launches sandboxed (proves seccomp profile grants user namespaces)
#   - optionally: sample report processed end-to-end (--job), and the pipeline
#     stages it needs ran (SMOKE_REQUIRED_STAGES)
#   - no traceback in the app and worker logs
#   - optionally: the backup and restore commands of docs/docker.md, as written
#     (--backup-restore, scripts/check_backup_restore_docker.sh)
#
# Usage: bash scripts/docker_smoke.sh [--no-build] [--job] [--backup-restore] [--keep] [--clean]
#   --no-build  reuse the existing images (CTI_IMAGE / CTI_WORKER_IMAGE) instead of building them
#   --job       upload tests/fixtures/sample_report.txt, wait for the job to finish,
#               then check that the stages in SMOKE_REQUIRED_STAGES ran (the LLM and
#               the NLP models ran, not only "the job did not fail")
#   --backup-restore  back this stack up with the commands of docs/docker.md, restore
#               the backup into a second, empty project (<project>-restored, on
#               CTI_PORT + 1), and check that its rows and files came back; that
#               project is deleted afterwards (ADR-0094 item 3)
#   --keep      leave the stack running afterwards
#   --clean     `docker compose down -v` afterwards (DELETES the volumes)
# The smoke runs in its own Compose project, ctiparsor-smoke. Another one, named
# by COMPOSE_PROJECT_NAME in the environment (never by .env), needs
# SMOKE_ALLOW_PROJECT set to the same name, and never takes --clean or
# --backup-restore; otherwise the script exits 2.
# Environment: DOCKER_BIN (default: docker), CTI_BIND / CTI_PORT (as in compose.yaml),
#              SMOKE_JOB_TIMEOUT (seconds, default 1800), SMOKE_HEALTH_TIMEOUT (default 180),
#              SMOKE_REQUIRED_STAGES (with --job: space-separated stages that must have
#              run, default "2c 2d 2e 3"; a stage turned off by the configuration is accepted)

set -u

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m'

FAILS=0

pass() {
    echo -e "${GREEN}PASS${NC}  $1"
}

fail() {
    echo -e "${RED}FAIL${NC}  $1"
    FAILS=$((FAILS + 1))
}

warn() {
    echo -e "${YELLOW}WARN${NC}  $1"
}

info() {
    echo -e "${BLUE}INFO${NC}  $1"
}

# ── Argument parsing ──────────────────────────────────────────────────────────
NO_BUILD=false
DO_JOB=false
BACKUP_RESTORE=false
KEEP=false
CLEAN=false

for arg in "$@"; do
    case "$arg" in
        --no-build) NO_BUILD=true ;;
        --job)      DO_JOB=true ;;
        --backup-restore) BACKUP_RESTORE=true ;;
        --keep)     KEEP=true ;;
        --clean)    CLEAN=true ;;
        *)          echo "Unknown option: $arg"; exit 2 ;;
    esac
done

# ── Prerequisites ─────────────────────────────────────────────────────────────
command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is required on the host"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required on the host"; exit 1; }

# The Compose project: the smoke's own, ctiparsor-smoke, unless the caller's
# COMPOSE_PROJECT_NAME names another AND SMOKE_ALLOW_PROJECT names the same one.
# An operator's shell may name the install, or a restored one (docs/docker.md),
# and the smoke would start that project's app and worker on the image under
# test (which migrates its database), write a report into it with --job, and
# stop it at the end.  scripts/check_offline_bundle_docker.sh allows ctiparsor
# on purpose, to smoke-test a restored install.  --clean (`down -v`) and
# --backup-restore (a test report written into the stack, its app and worker
# stopped) run only on the smoke's own project, allowed or not.
# All of it is settled before .env is read below, and read-only from here on:
# a .env cannot redirect the smoke (Compose would read its COMPOSE_PROJECT_NAME
# too, hence the export further down).
SMOKE_OWN_PROJECT=ctiparsor-smoke
SMOKE_PROJECT="${COMPOSE_PROJECT_NAME:-$SMOKE_OWN_PROJECT}"
if [ "$SMOKE_PROJECT" != "$SMOKE_OWN_PROJECT" ]; then
    if [ "${SMOKE_ALLOW_PROJECT:-}" != "$SMOKE_PROJECT" ]; then
        echo "ERROR: COMPOSE_PROJECT_NAME is $SMOKE_PROJECT, not the smoke's own" \
             "project, $SMOKE_OWN_PROJECT: the smoke would start that project on this" \
             "image and stop it afterwards. Unset COMPOSE_PROJECT_NAME, or set" \
             "SMOKE_ALLOW_PROJECT=$SMOKE_PROJECT to test that install on purpose." >&2
        exit 2
    fi
    if [ "$CLEAN" = true ] || [ "$BACKUP_RESTORE" = true ]; then
        echo "ERROR: --clean and --backup-restore run only on the smoke's own" \
             "project, $SMOKE_OWN_PROJECT, and COMPOSE_PROJECT_NAME is $SMOKE_PROJECT." >&2
        exit 2
    fi
fi
readonly SMOKE_OWN_PROJECT SMOKE_PROJECT CLEAN BACKUP_RESTORE

# compose.yaml bind-mounts .secrets/db_password into every service at
# /run/secrets/db_password (see its top-of-file comment) so CTI_DB_PASSWORD
# never appears in `docker inspect`/`docker compose config` output. This
# script drives `docker compose` directly rather than through the Makefile
# (whose `docker-up`/`docker-bootstrap` targets do this via a file
# prerequisite), so it materializes the same file itself.
# The repository root first: .env and .secrets/ are there, whatever the directory
# the smoke was started from (#542).
cd "$(dirname "$0")/.."
. scripts/offline_lib_docker.sh
CTI_ENV_FILE="${CTI_ENV_FILE:-.env}"
mkdir -p .secrets
chmod 700 .secrets
mkdir -p .secrets/env    # compose.yaml mounts it; Docker would create it as root
[ ! -O .secrets/env ] || chmod 755 .secrets/env
# The settings the smoke takes from .env, as compose does: the shell's value when it
# is set, else the one in .env, read as data and never sourced, so that a CRLF file
# gives no carriage return (#543).
for key in CTI_DB_PASSWORD CTI_BIND CTI_PORT SMOKE_HEALTH_TIMEOUT SMOKE_JOB_TIMEOUT SMOKE_REQUIRED_STAGES; do
    printf -v "$key" '%s' "${!key:-$(offline_env_value "$key" "$CTI_ENV_FILE")}"
done
: "${CTI_DB_PASSWORD:?Set CTI_DB_PASSWORD in $CTI_ENV_FILE (e.g. openssl rand -hex 24)}"
printf '%s' "$CTI_DB_PASSWORD" > .secrets/db_password
# World-readable, not owner-only: app/worker read it as uid 1001 and postgres
# as uid 70, none of which is the host user that just created the file.
chmod 644 .secrets/db_password

# ── Variables ─────────────────────────────────────────────────────────────────
DOCKER_BIN="${DOCKER_BIN:-docker}"
# The project chosen above, whatever .env set: compose.yaml names the install's
# project `ctiparsor`, so on a machine that runs CTIParsor `--clean` (`down -v`)
# would delete the real database and state volumes.
export COMPOSE_PROJECT_NAME="$SMOKE_PROJECT"
info "Compose project: $COMPOSE_PROJECT_NAME"
COMPOSE="$DOCKER_BIN compose"
BIND="${CTI_BIND:-127.0.0.1}"
PORT="${CTI_PORT:-8000}"
BASE="http://$BIND:$PORT"
SMOKE_HEALTH_TIMEOUT="${SMOKE_HEALTH_TIMEOUT:-180}"
SMOKE_JOB_TIMEOUT="${SMOKE_JOB_TIMEOUT:-1800}"
# Stages that must have run for --job to pass: a job that finishes with its LLM or
# its models missing degrades without an error (ADR-0059 stage report), so it is named.
SMOKE_REQUIRED_STAGES="${SMOKE_REQUIRED_STAGES:-2c 2d 2e 3}"

# ── Helpers ───────────────────────────────────────────────────────────────────
in_app() {
    $COMPOSE exec -T app "$@"
}

in_worker() {
    $COMPOSE exec -T worker "$@"
}

wait_healthy() {
    local start=$(date +%s)
    local timeout=$SMOKE_HEALTH_TIMEOUT
    local id
    while true; do
        id=$($COMPOSE ps -q app 2>/dev/null)
        if [ -n "$id" ]; then
            local status
            status=$($DOCKER_BIN inspect --format '{{.State.Health.Status}}' "$id" 2>/dev/null || echo "unknown")
            if [ "$status" = "healthy" ]; then
                local elapsed=$(( $(date +%s) - start ))
                info "Container healthy after ${elapsed}s"
                return 0
            fi
        fi
        local now=$(date +%s)
        if [ $((now - start)) -ge $timeout ]; then
            info "Timed out waiting for healthy status after ${timeout}s"
            return 1
        fi
        sleep 3
    done
}

# ── Step 1: compose file valid ────────────────────────────────────────────────
info "Checking compose file validity..."
if $COMPOSE config -q; then
    pass "compose file valid"
else
    fail "compose file valid"
fi

# ── Step 2: images built ───────────────────────────────────────────────────────
# Both targets of #1067: `app` on the api image, `worker` on the worker image.
if [ "$NO_BUILD" = false ]; then
    info "Building the api and worker images..."
    if $COMPOSE build app worker; then
        pass "images built (app, worker)"
    else
        fail "images built (app, worker)"
        echo "Aborting: cannot test without built images."
        exit 1
    fi
else
    info "Skipping build (--no-build)"
    pass "images built (skipped)"
fi

# ── Step 3: container healthy ─────────────────────────────────────────────────
info "Starting containers (api, worker and their database)..."
$COMPOSE up -d app worker
if wait_healthy; then
    pass "container healthy"
else
    fail "container healthy"
    # Every service, not only app: when a dependency (postgres) is the one
    # that never gets healthy, app has not even started and logs nothing.
    info "Dumping last 80 lines of logs of every service..."
    $COMPOSE logs --tail 80
    # Go directly to teardown
    if [ "$CLEAN" = true ]; then
        $COMPOSE down -v
    elif [ "$KEEP" = false ]; then
        $COMPOSE down
    fi
    echo "Smoke test: $FAILS failure(s)"
    exit 1
fi

# ── Step 4: GET /api/health ───────────────────────────────────────────────────
info "Checking /api/health..."
HEALTH_RESP=$(curl -fsS "$BASE/api/health" 2>/dev/null)
if echo "$HEALTH_RESP" | grep -q '"ok"'; then
    pass "GET /api/health"
else
    fail "GET /api/health"
fi

# ── Step 5: web UI served ─────────────────────────────────────────────────────
info "Checking web UI..."
UI_RESP=$(curl -fsS "$BASE/" 2>/dev/null)
if echo "$UI_RESP" | grep -q '<div id="root">'; then
    pass "web UI served"
else
    fail "web UI served"
fi

# ── Step 6: runs as uid 1001 ──────────────────────────────────────────────────
info "Checking user ID..."
UID_OUT=$(in_app id -u 2>/dev/null)
if [ "$UID_OUT" = "1001" ]; then
    pass "runs as uid 1001"
else
    fail "runs as uid 1001 (got: $UID_OUT)"
fi

# ── Step 7: root filesystem read-only ─────────────────────────────────────────
info "Checking root filesystem is read-only..."
FS_OUT=$(in_app sh -c 'touch /app/.smoke-probe 2>/dev/null && echo WRITABLE || echo READONLY' 2>/dev/null)
if [ "$FS_OUT" = "READONLY" ]; then
    pass "root filesystem read-only"
else
    fail "root filesystem read-only (got: $FS_OUT)"
fi

# ── Step 7b: nothing to install, script or become root with ──────────────────
# docker/harden.sh (#1465): no package manager, Perl, pip or setuid program in
# either image, and git and the CA certificates still work.
info "Checking the images are hardened..."
for hardened in in_app in_worker; do
    LEFT=$($hardened sh -c 'for c in apt-get perl pip pip3 su mount Xvfb; do command -v $c; done; find / -xdev -type f -perm /6000 2>/dev/null; true' 2>&1)
    if [ -z "$LEFT" ]; then
        pass "no package manager, Perl or setuid program ($hardened)"
    else
        fail "no package manager, Perl or setuid program ($hardened, left: $LEFT)"
    fi
    if $hardened sh -c 'cd /tmp && git init -q smoke-git && rm -r smoke-git && test -s "$(python -c "import ssl; print(ssl.get_default_verify_paths().capath)")/ca-certificates.crt"' 2>/dev/null; then
        pass "git and the CA certificates still work ($hardened)"
    else
        fail "git and the CA certificates still work ($hardened)"
    fi
done

if in_worker python -c "from importlib import util; import sys, lxml.etree; sys.exit(util.find_spec('playwright') is not None)" 2>/dev/null; then
    pass "worker imports lxml, and has no Playwright"
else
    fail "worker imports lxml, and has no Playwright"
fi

# ── Step 8: state and cache volumes writable ──────────────────────────────────
info "Checking volume writability..."
if in_app sh -c 'touch /app/state/.probe /app/cache/.probe && rm /app/state/.probe /app/cache/.probe' 2>/dev/null; then
    pass "state and cache volumes writable"
else
    fail "state and cache volumes writable"
fi

# ── Step 9: symlinks resolve into the volumes ─────────────────────────────────
info "Checking symlinks..."
UPLOADS_LINK=$(in_app readlink /app/uploads 2>/dev/null)
CORPORA_LINK=$(in_app readlink /app/corpora 2>/dev/null)
if [ "$UPLOADS_LINK" = "/app/state/uploads" ] && [ "$CORPORA_LINK" = "/app/cache/corpora" ]; then
    pass "symlinks resolve into the volumes"
else
    fail "symlinks resolve into the volumes (uploads: $UPLOADS_LINK, corpora: $CORPORA_LINK)"
fi

# ── Step 9b: job store on PostgreSQL (ADR-0045) ───────────────────────────────
# `backend()` answers from DATABASE_URL, and the round trip proves the app can
# actually reach the postgres service with the password compose handed it.
info "Checking the job store backend..."
BACKEND_OUT=$(in_app python -c "from api.db import backend, get_conn; print(backend(), get_conn().execute('SELECT 1').fetchone()[0])" 2>/dev/null)
if [ "$BACKEND_OUT" = "postgresql 1" ]; then
    pass "job store is PostgreSQL and answers"
else
    fail "job store is PostgreSQL and answers (got: $BACKEND_OUT)"
fi

# ── Step 9c: the worker container is up and owns the queue (ADR-0046) ────────
info "Checking the worker container..."
WORKER_ID=$($COMPOSE ps -q worker 2>/dev/null)
WORKER_STATE=$($DOCKER_BIN inspect --format '{{.State.Health.Status}}' "$WORKER_ID" 2>/dev/null || echo "missing")
for _ in $(seq 1 20); do
    [ "$WORKER_STATE" = "healthy" ] && break
    sleep 3
    WORKER_STATE=$($DOCKER_BIN inspect --format '{{.State.Health.Status}}' "$WORKER_ID" 2>/dev/null || echo "missing")
done
if [ "$WORKER_STATE" = "healthy" ]; then
    pass "worker container healthy"
else
    fail "worker container healthy (got: $WORKER_STATE)"
fi
API_ROLE=$(in_app python -c "from api import queue_loop; print(queue_loop.role())" 2>/dev/null)
if [ "$API_ROLE" = "api" ]; then
    pass "API runs with role api (never loads a model)"
else
    fail "API runs with role api (got: $API_ROLE)"
fi

# ── Step 9d: queue-status endpoint answers (ADR-0048) ─────────────────────────
info "Checking GET /api/queue/status..."
# Fetched, then parsed: never `curl | python3`, which reads as download-and-run.
QUEUE_JSON=$(curl -fsS "$BASE/api/queue/status" 2>/dev/null)
QUEUE_ROLE=$(printf '%s' "$QUEUE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("role"))' 2>/dev/null)
if [ "$QUEUE_ROLE" = "api" ]; then
    pass "queue status endpoint answers (role: $QUEUE_ROLE)"
else
    fail "queue status endpoint answers (got role: $QUEUE_ROLE)"
fi
# The worker is healthy (step 9c): its loop has run a pass, and written its row
# in worker_heartbeats.  No report yet, so it is listed idle.  At least one, not
# exactly one: a worker killed in the last hour on this project's database is
# still listed beside it (stale), and --scale may run more.
QUEUE_WORKERS=$(printf '%s' "$QUEUE_JSON" | python3 -c 'import json,sys; ws=json.load(sys.stdin)["workers"]; print(sum(w["role"] == "worker" and w["state"] == "idle" for w in ws), " ".join(str(w["role"]) + ":" + w["state"] for w in ws))' 2>/dev/null)
if [ "${QUEUE_WORKERS%% *}" -ge 1 ] 2>/dev/null; then
    pass "an idle worker is listed by the queue status (${QUEUE_WORKERS#* })"
else
    fail "an idle worker is listed by the queue status (got: $QUEUE_WORKERS)"
fi

# ── Step 10: python imports ───────────────────────────────────────────────────
# Since #1067 the two images carry two different venvs: `app` (the api target)
# has the light runtime only — no ML stack, the API never loads a model — and
# `worker` (the worker target) has the full one.  Each half is checked in the
# container that must have it.
info "Checking the API runtime imports in the app container..."
if in_app python -c "import magic, filetype, playwright, stix2validator, fastapi, uvicorn, psycopg, pydantic, slowapi, joserfc, httpx, argon2, dotenv" 2>/dev/null; then
    pass "python imports in app (api runtime, no ML stack)"
else
    fail "python imports in app (api runtime)"
fi

# ── Step 10a: the ML stack, in the worker container only (#1067) ────────────
info "Checking the ML imports in the worker container..."
if in_worker python -c "import torch, sentence_transformers, transformers, gliner" 2>/dev/null; then
    pass "ML imports in worker (torch, sentence_transformers, transformers, gliner)"
else
    fail "ML imports in worker (torch, sentence_transformers, transformers, gliner)"
fi
# The api image must NOT carry the ML stack: that is what keeps it light.
if in_app python -c "import torch" 2>/dev/null; then
    fail "the api image carries torch (the light venv should not)"
else
    pass "the api image carries no torch"
fi

# ── Step 10b: the parsers OpenCTI checks Indicator patterns with ──────────────
# A parser that fails to import does not fail a job: its rules ship marked
# unverified (ADR-0067, ADR-0070), so check the import here.  parsuricata
# needs lark-parser's `lark`, which lark 1.x overwrites (requirements/requirements.txt).
info "Checking the OpenCTI pattern parsers..."
if in_app python -c "import yara, sigma.collection, parsuricata" 2>/dev/null; then
    pass "yara-python, pysigma and parsuricata import"
else
    fail "yara-python, pysigma and parsuricata import"
fi

# ── Step 10c: Stage 5's JSON schemas are in the image ─────────────────────────
# stix2-validator's wheel ships without them; the Dockerfile installs the
# repository's copy into the package.  Without them every bundle is
# 'unverified' (ADR-0069, amendment of 2026-10-10).
info "Checking the STIX JSON schemas..."
if in_app python -c "import sys; from pipeline.stage5_validation import _schemas_installed; sys.exit(0 if _schemas_installed() else 1)" 2>/dev/null; then
    pass "STIX JSON schemas installed: Stage 5 validates bundles in full"
else
    fail "STIX JSON schemas installed"
fi

# ── Step 11: google-re2 available (ADR-0049) ──────────────────────────────────
info "Checking re2..."
if in_app python -c "import re2" 2>/dev/null; then
    pass "re2 available — most Stage 2 regexes run in guaranteed linear time"
else
    warn "re2 not available (Stage 2 falls back to the stdlib re module)"
fi

# ── Step 12: chromium present ─────────────────────────────────────────────────
info "Checking Chromium presence..."
if in_app python -c "from pipeline.web_capture import check_chromium_installed as c; import sys; h = c(); print(h or 'chromium present'); sys.exit(1 if h else 0)" 2>/dev/null; then
    pass "chromium present"
else
    fail "chromium present"
fi

# ── Step 13: chromium launches sandboxed ──────────────────────────────────────
# This is the check that proves the seccomp profile grants user namespaces;
# without it Chromium dies at launch with "No usable sandbox".
info "Checking Chromium sandbox launch..."
if in_app python -c "
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(headless=True, chromium_sandbox=True)
    print('chromium', b.version)
    b.close()
" 2>/dev/null; then
    pass "chromium launches sandboxed"
else
    fail "chromium launches sandboxed"
fi

# ── Step 14: sample report processed (optional) ───────────────────────────────
if [ "$DO_JOB" = true ]; then
    info "Uploading sample report..."
    UPLOAD_RESP=$(curl -fsS -F "file=@tests/fixtures/sample_report.txt" "$BASE/api/upload" 2>/dev/null)
    if [ -z "$UPLOAD_RESP" ]; then
        fail "sample report processed (upload failed)"
    else
        JOB_ID=$(echo "$UPLOAD_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])' 2>/dev/null)
        if [ -z "$JOB_ID" ]; then
            fail "sample report processed (no job_id in response)"
        else
            info "Job ID: $JOB_ID — waiting for completion (timeout: ${SMOKE_JOB_TIMEOUT}s)..."
            JOB_START=$(date +%s)
            FINAL_STATUS=""
            while true; do
                JOB_RESP=$(curl -fsS "$BASE/api/jobs/$JOB_ID" 2>/dev/null)
                STATUS=$(echo "$JOB_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))' 2>/dev/null)
                if [ -z "$STATUS" ] || ! echo "$STATUS" | grep -qE '^(uploaded|queued|processing)$'; then
                    FINAL_STATUS="$STATUS"
                    break
                fi
                NOW=$(date +%s)
                if [ $((NOW - JOB_START)) -ge $SMOKE_JOB_TIMEOUT ]; then
                    FINAL_STATUS="timeout"
                    break
                fi
                sleep 5
            done

            if [ -n "$FINAL_STATUS" ] && [ "$FINAL_STATUS" != "failed" ] && [ "$FINAL_STATUS" != "timeout" ]; then
                pass "sample report processed (status: $FINAL_STATUS)"
                # The report must have run in the worker container, not in the API.
                if $COMPOSE logs worker 2>&1 | grep -q "Spawning isolated subprocess for job $JOB_ID"; then
                    pass "report was processed by the worker container"
                else
                    fail "report was processed by the worker container (no spawn line in its logs)"
                fi
                if $COMPOSE logs app 2>&1 | grep -q "Spawning isolated subprocess"; then
                    fail "API container spawned no pipeline process"
                else
                    pass "API container spawned no pipeline process"
                fi
                # The stage report (ADR-0059) says which stages ran. It is read in the app
                # container, as step 9b reads the job store, and judged here on the host.
                STAGE_JSON=$(in_app python -c "
import json, sys
from api.db import get_conn
with get_conn() as conn:
    row = conn.execute('SELECT run_config_json FROM jobs WHERE id=?', (sys.argv[1],)).fetchone()
rc = json.loads(row['run_config_json']) if row and row['run_config_json'] else {}
print(json.dumps(rc.get('stage_report')))
" "$JOB_ID" 2>/dev/null)
                # One "stage" line per stage (shown) and one "problem:" line per stage that
                # does not count; exit status 1 when there is any problem.
                STAGE_LINES=$(printf '%s' "$STAGE_JSON" | python3 scripts/smoke_stage_report.py "$SMOKE_REQUIRED_STAGES")
                STAGE_RC=$?
                STAGE_PROBLEMS=""
                while IFS= read -r line; do
                    case "$line" in
                        "problem: "*) STAGE_PROBLEMS="${STAGE_PROBLEMS:+$STAGE_PROBLEMS; }${line#problem: }" ;;
                        *) info "$line" ;;
                    esac
                done <<< "$STAGE_LINES"
                if [ "$STAGE_RC" -eq 0 ]; then
                    pass "pipeline stages ran"
                else
                    fail "pipeline stages ran (${STAGE_PROBLEMS:-the stage report could not be checked})"
                fi
                # Check bundle export
                COUNTS=$(echo "$JOB_RESP" | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('entity_count')) + ' entities, ' + str(d.get('relationship_count')) + ' relationships')" 2>/dev/null)
                info "Job result: $COUNTS"
                # Parsed, not grepped: FastAPI serialises without spaces, a pretty-printer with them.
                BUNDLE_JSON=$(curl -fsS "$BASE/api/jobs/$JOB_ID/bundle" 2>/dev/null)
                BUNDLE_OBJECTS=$(printf '%s' "$BUNDLE_JSON" \
                    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["objects"]) if d.get("type") == "bundle" else "")' 2>/dev/null)
                if [ -n "$BUNDLE_OBJECTS" ]; then
                    pass "bundle exported ($BUNDLE_OBJECTS STIX objects)"
                else
                    fail "bundle exported"
                fi
            else
                fail "sample report processed (final status: $FINAL_STATUS)"
            fi
        fi
    fi
fi

# ── Step 15: no traceback in the logs ─────────────────────────────────────────
# The pipeline runs in the worker container (ADR-0046): its log is checked too.
info "Checking logs for tracebacks..."
TRACEBACK_COUNT=$($COMPOSE logs app worker 2>&1 | grep -ci traceback || true)
if [ "$TRACEBACK_COUNT" -gt 0 ]; then
    warn "tracebacks in the app and worker logs (found $TRACEBACK_COUNT)"
else
    pass "no traceback in the app and worker logs"
fi

# ── Step 15b: backup and restore (optional) ──────────────────────────────────
# The commands of docs/docker.md, "Data and backups", as written there: this
# stack backed up, the backup restored into a second project with empty
# volumes, its rows and files compared (ADR-0094 item 3).
if [ "$BACKUP_RESTORE" = true ]; then
    info "Backing up this stack and restoring it into an empty project..."
    if CTI_BIND="$BIND" CTI_PORT="$PORT" DOCKER_BIN="$DOCKER_BIN" SMOKE_HEALTH_TIMEOUT="$SMOKE_HEALTH_TIMEOUT" \
            bash scripts/check_backup_restore_docker.sh; then
        pass "backup restored into an empty project, with the commands of docs/docker.md"
    else
        fail "backup restored into an empty project, with the commands of docs/docker.md"
    fi
fi

# ── Step 16: Teardown ─────────────────────────────────────────────────────────
if [ "$KEEP" = true ]; then
    info "Keeping stack running (--keep)"
elif [ "$CLEAN" = true ]; then
    info "Tearing down with volume deletion (--clean)..."
    $COMPOSE down -v
else
    info "Tearing down stack..."
    $COMPOSE down
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
if [ $FAILS -gt 0 ]; then
    echo -e "${RED}Smoke test: $FAILS failure(s)${NC}"
    exit 1
else
    echo -e "${GREEN}Smoke test: 0 failure(s)${NC}"
    exit 0
fi
