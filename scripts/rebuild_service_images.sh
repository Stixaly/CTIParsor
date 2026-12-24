#!/usr/bin/env bash
# Refresh OS packages in the active patched services on a connected upgrade.
# The API and worker keep the release digests supplied by the operator.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/offline_lib_docker.sh"
offline_check_patched_override

active=$(docker compose config --services)
if ! grep -Fxq postgres <<< "$active"; then
    echo "Cannot rebuild service images without an active postgres service" >&2
    exit 1
fi

services=(postgres)
for service in proxy ollama; do
    if grep -Fxq "$service" <<< "$active"; then
        services+=("$service")
    fi
done
docker compose build --no-cache "${services[@]}"
