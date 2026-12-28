#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# scripts/package_offline_docker.sh — build a Docker-based air-gap install
# bundle (ADR-0054, supersedes ADR-0040's scripts/package_offline.sh).
#
# Run on a CONNECTED machine with Docker, of the SAME CPU architecture as the
# target host — Docker images are architecture-specific, there is no
# cross-arch fallback the way there was for the old wheel bundle.
#
#   bash scripts/package_offline_docker.sh [--with-llm[=MODEL[,MODEL...]]] [--with-proxy] [--output DIR]
#
# Produces dist/cti-parsor-offline-docker-<rev>-<arch>.tar (+ .sha256).
# OFFLINE_SIGNING_KEY=<SSH private key> signs the bundle's SHA256SUMS; its
# sha256 is printed either way, to pass to the target by another channel.
# Install it on the target with the steps the script prints at the end: the
# bundle plus the source tree at this commit, then bash setup.sh --offline=<dir>
#
# The bundle carries BOTH CTIParsor images of this commit (#1067/ADR-0133):
# the api image (CTI_IMAGE, the `app` service) and the worker image
# (CTI_WORKER_IMAGE, the `worker`/`bootstrap` services) — `docker save` takes
# several references into the one images.tar.gz — beside postgres,
# capture-proxy and alpine (upstream bases pinned by digest, ALPINE_IMAGE in
# scripts/offline_lib_docker.sh, #1217).
# =============================================================================

cd "$(dirname "$0")/.."
# shellcheck source=scripts/offline_lib_docker.sh
source scripts/offline_lib_docker.sh

WITH_LLM=false
WITH_PROXY=false
OLLAMA_MODEL="${OLLAMA_MODEL:-mistral}"
MODEL_ARG=""
MODEL_GIVEN=false
OUTPUT_DIR="dist"
STAGE_DIR="offline"

usage() {
    cat <<'EOF'
Usage: bash scripts/package_offline_docker.sh [options]

  --with-llm[=MODEL[,MODEL...]]
                        Also bundle local Ollama models (default: mistral, or
                        $OLLAMA_MODEL when set). The first is the text model;
                        the others are for Stage 1f (vision). Requires network
                        access to pull them during packaging.
  --with-proxy          Also bundle the proxy profile's TLS + password front
                        (its nginx image, docs/docker.md), so it runs air-gapped.
  --output DIR          Where to write the packed tarball (default: dist)
  -h, --help            Show this help

  OFFLINE_SIGNING_KEY   SSH private key that signs the bundle (environment)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --with-llm) WITH_LLM=true; shift ;;
        --with-llm=*) WITH_LLM=true; MODEL_ARG="${1#*=}"; MODEL_GIVEN=true; shift ;;
        --with-proxy) WITH_PROXY=true; shift ;;
        --output) OUTPUT_DIR="${2:?--output needs a directory}"; shift 2 ;;
        --output=*) OUTPUT_DIR="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) offline_die "unknown argument: $1 (see --help)" ;;
    esac
done

# One comma-separated list; the first name is the text model. An empty name
# (`a,,b`, `,a`, `a,`, `--with-llm=`) is refused, not silently dropped. Names are
# limited to Ollama's characters: BUNDLE_OLLAMA_MODEL is read by setup.sh on
# the target, which refuses anything else (offline_read_bundle_env).
OLLAMA_MODELS=()
if $WITH_LLM; then
    if [ "$MODEL_GIVEN" = true ]; then LLM_LIST="$MODEL_ARG"; else LLM_LIST="$OLLAMA_MODEL"; fi
    model_list_re='^[A-Za-z0-9._/:-]+(,[A-Za-z0-9._/:-]+)*$'
    [[ "$LLM_LIST" =~ $model_list_re ]] \
        || offline_die "--with-llm: '$LLM_LIST' is not a comma-separated list of model names (letters, digits and . _ / : - only; no empty name)"
    IFS=',' read -r -a OLLAMA_MODELS <<< "$LLM_LIST"
    echo "  models: ${OLLAMA_MODELS[*]} (the first is the text model)"
fi
if $WITH_PROXY; then
    echo "  proxy: bundled (--with-proxy)"
fi

command -v docker >/dev/null 2>&1 || offline_die "docker not found on PATH"
docker compose version >/dev/null 2>&1 || offline_die "docker compose plugin not found"
[ -f .secrets/db_password ] || offline_die ".secrets/db_password missing — run 'bash setup.sh' first"

offline_check_signing_key
offline_check_patched_override
GIT_REV=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
ARCH=$(uname -m)
BUILT_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR" "$OUTPUT_DIR"

echo "=== [1/8] Building the app and worker images (#1067: both targets, one commit) ==="
CTI_GIT_REV="$(git rev-parse HEAD 2>/dev/null || echo unknown)" docker compose build app worker

echo "=== [2/8] Preparing supporting images ==="
# The inventory includes profiles already enabled in .env as well as the
# explicit flags. Rebuild each included patch layer exactly once.
IMAGES_LIST=$(offline_bundle_images "$WITH_LLM" "$WITH_PROXY")
mapfile -t IMAGES <<< "$IMAGES_LIST"
docker compose build --no-cache postgres
docker compose pull capture-proxy
# Pinned by digest (ALPINE_IMAGE in
# scripts/offline_lib_docker.sh, #1217): the volume tar steps below run it.
docker pull "$ALPINE_IMAGE"
if grep -q '^localhost/ctiparsor-ollama:' <<< "$IMAGES_LIST"; then
    docker compose --profile ollama build --no-cache ollama
fi
if grep -q '^localhost/ctiparsor-nginx:' <<< "$IMAGES_LIST"; then
    docker compose --profile proxy build --no-cache proxy
fi
if grep -q '^localhost/ctiparsor-prometheus:' <<< "$IMAGES_LIST"; then
    docker compose --profile monitoring build --no-cache prometheus
fi
if grep -q '^localhost/ctiparsor-grafana:' <<< "$IMAGES_LIST"; then
    docker compose --profile monitoring build --no-cache grafana
fi

# The names compose gives postgres, from the shell or .env (#306).
DB_USER=$(offline_db_setting CTI_DB_USER)
DB_NAME=$(offline_db_setting CTI_DB_NAME)

echo "=== [3/8] Saving images → images.tar.gz ==="
echo "  images: ${IMAGES[*]}"
offline_docker_save_images "$STAGE_DIR/images.tar.gz" "${IMAGES[@]}"

echo "=== [4/8] Running bootstrap locally (populates cti-cache + the rule store) ==="
docker compose up -d postgres
offline_wait_postgres_healthy 90 \
    || offline_die "postgres did not become healthy — check 'docker compose logs postgres'"
# --strict: a model that does not download or load from the cache, or a corpus that
# does not sync, fails here instead of shipping an incomplete bundle. The -e pairs
# undo the offline settings that setup.sh --offline writes into .env (and a later
# build from this checkout would inherit): building the bundle needs the Hub.
# bootstrap --strict sets them to 1 itself for its own offline check.
docker compose --profile bootstrap run --rm -e HF_HUB_OFFLINE=0 -e TRANSFORMERS_OFFLINE=0 bootstrap bootstrap --strict
rule_count=$(offline_pg_exec psql -U "$DB_USER" -d "$DB_NAME" -tAc \
    "SELECT count(*) FROM detection_rules") \
    || offline_die "cannot count the rules after bootstrap — check 'docker compose logs postgres'"
[ "$rule_count" -gt 0 ] || offline_die "the rule store is empty after bootstrap — refusing to build a bundle without rules"

echo "=== [5/8] Exporting cti-cache (NLP models + corpus clones) ==="
docker run --rm \
    -v "ctiparsor_cti-cache:/data:ro" \
    -v "$(pwd)/$STAGE_DIR:/backup" \
    "$ALPINE_IMAGE" tar czf /backup/cti-cache.tar.gz -C /data .

echo "=== [6/8] Exporting the schema + the rule store (pg_dump, no reports) ==="
db_tables=$(offline_pg_exec psql -U "$DB_USER" -d "$DB_NAME" -tAc \
    "SELECT tablename FROM pg_tables WHERE schemaname='public'") \
    || offline_die "cannot list the tables of ${DB_NAME}"
[ -n "$db_tables" ] || offline_die "no table in public — wrong database?"
# The schema of every table is exported, the data only of the rule store and of
# schema_migrations (the version the bundle is at). The rest is the job store: the
# analysts' reports, which stay on the machine that made them.
# shellcheck disable=SC2086  # OFFLINE_RULE_STORE_TABLES is a word list
mapfile -t args < <(printf '%s\n' "$db_tables" | offline_exclude_data_args $OFFLINE_RULE_STORE_TABLES schema_migrations)
# --schema=public: the other schemas (the throwaway t_<hex> ones of the test suite
# share this database) stay out, and --no-blobs leaves out the large objects.
offline_pg_exec pg_dump -Fc --schema=public --no-blobs -U "$DB_USER" -d "$DB_NAME" "${args[@]}" \
    > "$STAGE_DIR/ctiparsor.dump"
# The table of contents of the dump is checked too: a data entry of any other table
# stops the packaging here, before the bundle is made, and so does a listing that
# cannot be read.
toc=$(offline_pg_exec pg_restore -l < "$STAGE_DIR/ctiparsor.dump") \
    || offline_die "cannot read the table of contents of $STAGE_DIR/ctiparsor.dump"
# shellcheck disable=SC2086  # OFFLINE_RULE_STORE_TABLES is a word list
printf '%s\n' "$toc" | offline_check_dump_data $OFFLINE_RULE_STORE_TABLES schema_migrations

if $WITH_LLM; then
    echo "=== [7/8] Pulling and exporting the Ollama models (${OLLAMA_MODELS[*]}) ==="
    docker compose --profile ollama up -d ollama
    for _ in $(seq 1 30); do
        docker compose exec -T ollama ollama list >/dev/null 2>&1 && break
        sleep 2
    done
    docker compose exec -T ollama ollama list >/dev/null 2>&1 || offline_die "ollama did not answer within 60 s"
    for model in "${OLLAMA_MODELS[@]}"; do
        docker compose exec -T ollama ollama pull "$model"
    done
    docker run --rm \
        -v "ctiparsor_ollama-models:/data:ro" \
        -v "$(pwd)/$STAGE_DIR:/backup" \
        "$ALPINE_IMAGE" tar czf /backup/ollama-models.tar.gz -C /data .
else
    echo "=== [7/8] Skipping Ollama (pass --with-llm to include a local model) ==="
fi

echo "=== [8/8] Manifest, checksums, pack ==="
{
    echo "BUNDLE_ARCH=$ARCH"
    echo "BUNDLE_GIT_REV=$GIT_REV"
    echo "BUNDLE_BUILT_AT=$BUILT_AT"
    echo "BUNDLE_IMAGES=\"${IMAGES[*]}\""
    echo "BUNDLE_DB_USER=${DB_USER}"
    echo "BUNDLE_DB_NAME=${DB_NAME}"
    if $WITH_LLM; then
        # The first model is the text model (setup.sh wires it into .env);
        # BUNDLE_OLLAMA_MODELS lists all of them, for the vision hint.
        echo "BUNDLE_OLLAMA_MODEL=${OLLAMA_MODELS[0]}"
        echo "BUNDLE_OLLAMA_MODELS=\"${OLLAMA_MODELS[*]}\""
    fi
} > "$STAGE_DIR/bundle.env"

offline_seal_bundle "$STAGE_DIR"
DIGEST=$(offline_bundle_digest "$STAGE_DIR")

TARBALL="$OUTPUT_DIR/cti-parsor-offline-docker-${GIT_REV}-${ARCH}.tar"
tar -cf "$TARBALL" -C "$(dirname "$STAGE_DIR")" "$(basename "$STAGE_DIR")"
# Recorded from inside the output directory, so the checksum names the bare file:
# `sha256sum -c <name>.sha256` then works in dist/ and after the transfer, where
# the .tar and the .sha256 sit side by side.
TARBALL_NAME="$(basename "$TARBALL")"
( cd "$OUTPUT_DIR" && sha256sum "$TARBALL_NAME" > "$TARBALL_NAME.sha256" )

echo ""
echo "  Bundle: $TARBALL ($(du -h "$TARBALL" | cut -f1))"
echo "  Verify in transit (run where the .tar and the .sha256 sit together):"
echo "      sha256sum -c $TARBALL_NAME.sha256"
echo ""
echo "  On this machine, archive the source tree at this commit ($GIT_REV):"
echo "      git archive --format=tar.gz -o ctiparsor-src.tar.gz HEAD"
echo "  Copy both files to the target, then install there:"
echo "      mkdir ctiparsor && tar xzf ctiparsor-src.tar.gz -C ctiparsor"
echo "      mkdir bundle && tar xf $(basename "$TARBALL") -C bundle && cd ctiparsor"
echo "      OFFLINE_BUNDLE_DIGEST=<digest> bash setup.sh --offline=../bundle/$(basename "$STAGE_DIR")"
echo ""
echo "  <digest> is the sha256 of SHA256SUMS. Send it by another channel than the bundle:"
echo "      $DIGEST"
if [ -n "${OFFLINE_SIGNING_KEY:-}" ]; then
    echo "  The bundle is signed: OFFLINE_ALLOWED_SIGNERS=<allowed_signers file> works instead."
fi
