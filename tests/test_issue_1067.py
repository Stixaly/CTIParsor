"""Feature #1067: one Dockerfile, two targets (api / worker), two locks, and a
compose stack that maps each service to its target.

Everything here is static — no Docker needed: the Dockerfile and compose.yaml
are parsed, the locks are compared pin by pin, and the scripts and workflows
that must know about the two images are grepped.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
DOCKERFILE = (REPO / "Dockerfile").read_text(encoding="utf-8")
COMPOSE = yaml.safe_load((REPO / "compose.yaml").read_text(encoding="utf-8"))
DOCKERIGNORE = (REPO / ".dockerignore").read_text(encoding="utf-8")
SMOKE = (REPO / "scripts" / "docker_smoke.sh").read_text(encoding="utf-8")
OPENCTI_WF = (REPO / ".github" / "workflows" / "opencti-qualification.yml").read_text(encoding="utf-8")
OPENCTI_CHECK = (REPO / "scripts" / "check_opencti_candidate.sh").read_text(encoding="utf-8")
MAKEFILE = (REPO / "Makefile").read_text(encoding="utf-8")
ENV_EXAMPLE = (REPO / ".env.example").read_text(encoding="utf-8")
LOCK_SH = (REPO / "scripts" / "lock.sh").read_text(encoding="utf-8")
PACKAGE_OFFLINE = (REPO / "scripts" / "package_offline_docker.sh").read_text(encoding="utf-8")


def _stage(name: str) -> str:
    """The body of a Dockerfile stage, from its FROM line to the next one."""
    m = re.search(rf"^FROM \S+ AS {re.escape(name)}\b(.*?)(?=^FROM |\Z)", DOCKERFILE, re.M | re.S)
    assert m, f"no stage named {name!r} in the Dockerfile"
    return m.group(1)


def _pins(path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9._-]+)==([^ ;]+)", line)
        if m:
            pins[m.group(1).lower().replace("_", "-")] = m.group(2)
    return pins


def test_dockerfile_has_api_and_worker_targets_with_a_default() -> None:
    assert re.search(r"^FROM app-code AS api\b", DOCKERFILE, re.M)
    assert re.search(r"^FROM app-code AS worker\b", DOCKERFILE, re.M)
    # a bare `docker build .` produces the LAST stage: the api image
    assert DOCKERFILE.rstrip().endswith("FROM api")


def test_api_target_has_the_light_venv_ui_and_chromium() -> None:
    api = _stage("api")
    assert "COPY --from=venv-api /opt/venv /opt/venv" in api
    assert "requirements-api.lock.txt" in _stage("venv-api")
    assert "playwright install" in api                      # Chromium, URL tab (ADR-0029)
    assert "COPY --from=ui /ui/dist /app/frontend/dist" in api
    assert "COPY run_api.py" in api
    assert "EXPOSE 8000" in api and 'CMD ["serve"]' in api


def test_worker_target_has_the_full_venv_and_no_ui_no_chromium() -> None:
    worker = _stage("worker")
    assert "COPY --from=venv-full /opt/venv /opt/venv" in worker
    assert "tesseract-ocr" in worker                          # OCR runs in the pipeline
    assert "playwright install" not in worker
    assert "frontend/dist" not in worker
    assert "run_api.py" not in worker
    assert "EXPOSE" not in worker and 'CMD ["worker"]' in worker


def test_both_targets_share_the_common_layers() -> None:
    # the code and the runtime base are single stages the two targets extend
    assert re.search(r"^FROM runtime-base AS app-code\b", DOCKERFILE, re.M)
    assert re.search(r"^FROM builddeps AS venv-full\b", DOCKERFILE, re.M)
    assert re.search(r"^FROM builddeps AS venv-api\b", DOCKERFILE, re.M)
    # no `COPY . /app/` any more: only the paths the runtime reads
    assert not re.search(r"^COPY \. /app/?\s*$", DOCKERFILE, re.M)


def test_compose_maps_each_service_to_its_target() -> None:
    services = COMPOSE["services"]
    assert services["app"]["build"]["target"] == "api"
    assert services["worker"]["build"]["target"] == "worker"
    assert services["bootstrap"]["build"]["target"] == "worker"
    assert services["dev"]["build"]["target"] == "dev"
    # two image names, two variables
    assert "CTI_IMAGE" in services["app"]["image"]
    assert "CTI_WORKER_IMAGE" in services["worker"]["image"]
    assert "CTI_WORKER_IMAGE" in services["bootstrap"]["image"]
    # the hardening anchor is still shared by both targets
    app = services["app"]
    worker = services["worker"]
    for key in ("read_only", "cap_drop", "security_opt", "tmpfs"):
        assert key in app and key in worker
    assert app["cap_drop"] == ["ALL"] and worker["cap_drop"] == ["ALL"]


def test_api_lock_is_hashed_and_a_subset_of_the_full_lock() -> None:
    req = REPO / "requirements"
    api_lock = req / "requirements-api.lock.txt"
    assert api_lock.is_file()
    text = api_lock.read_text(encoding="utf-8")
    pins = _pins(api_lock)
    assert pins, "the api lock pins nothing"
    # every pin carries at least one sha256 (ADR-0080: --require-hashes installs)
    pin_blocks = [b for b in re.split(r"\n(?=[A-Za-z0-9._-]+==)", text) if re.match(r"^[A-Za-z0-9._-]+==", b)]
    assert len(pin_blocks) == len(pins), "a pin of requirements-api.lock.txt has no block"
    for block in pin_blocks:
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", block), f"no sha256 in: {block.splitlines()[0]}"
    # same versions as the image (worker) lock: no drift between the two targets
    full = _pins(req / "requirements.lock.txt")
    for name, version in pins.items():
        assert full.get(name) == version, f"{name} differs: api {version} vs full {full.get(name)}"
    # the light venv: the API and the URL tab, no ML stack
    assert "fastapi" in pins and "uvicorn" in pins and "playwright" in pins
    assert "torch" not in pins and "sentence-transformers" not in pins and "gliner" not in pins


def test_dockerignore_keeps_the_dead_trees_out_of_the_context() -> None:
    for entry in ("evaluation/", "fuzz/", "tests/", "docs/", ".git/"):
        assert re.search(rf"^{re.escape(entry)}$", DOCKERIGNORE, re.M), entry


def test_entrypoint_refuses_serve_in_the_worker_image() -> None:
    entrypoint = (REPO / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
    assert "/app/run_api.py" in entrypoint
    assert "target 'worker'" in entrypoint


# ── The review fixes: the smoke split per target, the worker image pinned where
# the api image is, both targets built, and the env/lock/bundle documentation.


def test_smoke_checks_api_imports_in_app_and_the_ml_stack_in_worker() -> None:
    # the old combined check (ML imports in app) is gone
    assert "sentence_transformers, transformers, gliner, stix2validator" not in SMOKE
    # app: the light runtime only — the API's own imports, no ML stack
    app_checks = [line for line in SMOKE.splitlines()
                  if line.startswith('if in_app python -c "import ') and "stix2validator" in line]
    assert len(app_checks) == 1, app_checks
    mods = app_checks[0].split('"import ', 1)[1].split('"')[0].split(", ")
    for mod in ("magic", "playwright", "stix2validator", "fastapi", "uvicorn", "psycopg"):
        assert mod in mods, f"{mod} missing from the app import check"
    for ml in ("torch", "sentence_transformers", "transformers", "gliner"):
        assert ml not in mods, f"{ml} must not be imported in the api image"
    # worker: the ML stack of the full venv
    worker_checks = [line for line in SMOKE.splitlines() if line.startswith('if in_worker python -c "import ')]
    assert len(worker_checks) == 1, worker_checks
    wmods = worker_checks[0].split('"import ', 1)[1].split('"')[0].split(", ")
    for ml in ("torch", "sentence_transformers", "transformers", "gliner"):
        assert ml in wmods, f"{ml} missing from the worker import check"
    # and the api image must carry no torch at all
    assert 'in_app python -c "import torch"' in SMOKE


def test_smoke_builds_and_starts_both_targets() -> None:
    assert "$COMPOSE build app worker" in SMOKE          # step 2 builds both targets
    assert "$COMPOSE up -d app worker" in SMOKE         # step 3 starts both


def test_opencti_qualification_pins_the_worker_image_of_the_same_commit() -> None:
    # both jobs (qualified, latest) resolve and verify the -worker package
    assert OPENCTI_WF.count('worker_image="$name-worker:sha-${GITHUB_SHA}"') == 2
    assert OPENCTI_WF.count('docker buildx imagetools inspect "$worker_image" > /dev/null') == 2
    # and pass it to the check beside the api image
    assert OPENCTI_WF.count('--worker-image "${{ steps.image.outputs.worker_image }}"') == 2


def test_opencti_candidate_pins_cti_worker_image_and_checks_the_commit() -> None:
    assert "--worker-image)" in OPENCTI_CHECK
    # default derivation: the api image's tag on the <repo>-worker package
    assert 'WORKER_IMAGE="${IMAGE%:*}-worker:${IMAGE##*:}"' in OPENCTI_CHECK
    # compose.env pins BOTH digests, so `up --no-build --pull never app worker` works
    assert re.search(r"CTI_IMAGE=\$DIGEST_REF\nCTI_WORKER_IMAGE=\$WORKER_DIGEST_REF", OPENCTI_CHECK)
    # the worker image's commit label must equal the api image's
    assert '[ "$WORKER_COMMIT" = "$COMMIT" ]' in OPENCTI_CHECK
    assert "same commit" in OPENCTI_CHECK
    # recorded in candidate.json
    assert '"worker_digest_ref"' in OPENCTI_CHECK


def test_makefile_builds_app_and_worker() -> None:
    docker_build = re.search(r"^docker-build:\n((?:\t.*\n)+)", MAKEFILE, re.M)
    assert docker_build and "docker compose build app worker" in docker_build.group(1)
    update_deps = re.search(r"^update-deps:\n((?:\t.*\n)+)", MAKEFILE, re.M)
    assert update_deps and "docker compose build app worker" in update_deps.group(1)


def test_env_example_documents_both_image_variables_and_the_contract_records_them() -> None:
    assert re.search(r"^# CTI_IMAGE=ctiparsor:local$", ENV_EXAMPLE, re.M)
    assert re.search(r"^# CTI_WORKER_IMAGE=ctiparsor:worker$", ENV_EXAMPLE, re.M)
    entries = json.loads((REPO / "contract" / "config.json").read_text(encoding="utf-8"))["entries"]
    assert entries["env CTI_IMAGE"] == {"set": False, "values": ["ctiparsor:local"]}
    assert entries["env CTI_WORKER_IMAGE"] == {"set": False, "values": ["ctiparsor:worker"]}


def test_lock_sh_regenerates_the_api_lock_with_the_full_pipeline() -> None:
    # same uv compile, constrained by the full lock so the versions cannot drift
    assert re.search(r"common requirements-api\.txt -c requirements\.lock\.txt \$NOT_SHIPPED "
                     r"-o requirements-api\.lock\.txt", LOCK_SH)
    # its hashes are rewritten to PyPI's files, like the other locks
    assert re.search(r"\$HASHES requirements-api\.lock\.txt", LOCK_SH)
    # and it is in the summary loop
    assert re.search(r"for f in requirements\.lock\.txt .*requirements-api\.lock\.txt", LOCK_SH)


def test_package_offline_builds_and_bundles_both_images() -> None:
    assert "docker compose build app worker" in PACKAGE_OFFLINE
    # the bundle's image list comes from `docker compose config --images`, which
    # names the worker service's image too (CTI_WORKER_IMAGE, default ctiparsor:worker)
    assert "CTI_WORKER_IMAGE" in (REPO / "compose.yaml").read_text(encoding="utf-8")
