"""Offline contracts for the patched service images and their Grype scans (#1465)."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import scan_compose_images as sci  # noqa: E402

DOCKERFILE = ROOT / "docker/patched/Dockerfile"
COMPOSE = ROOT / "compose.yaml"
WORKFLOW = ROOT / ".github/workflows/third-party-image-scans.yml"


def test_final_images_scanned_under_existing_categories() -> None:
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    expected = {
        "postgres": "compose-production-postgres",
        "proxy": "compose-production-nginx",
        "ollama": "compose-production-ollama-ollama",
        "grafana": "compose-production-grafana-grafana",
        "prometheus": "compose-production-prom-prometheus",
    }
    targets = sci.discover_compose_images(ROOT)
    assert {t.build_target: t.category for t in targets if t.build_target} == expected
    for target in targets:
        row = target.to_matrix_entry()
        if not target.build_target:
            assert row["build_target"] == ""
            assert row["scan_image"] == f"registry:{target.image}"
            continue
        assert f"FROM {target.image} AS {target.build_target}" in DOCKERFILE.read_text(encoding="utf-8")
        for service_id in target.services:
            service = services[service_id.split(":")[1]]
            assert service["build"] == {"context": "./docker/patched", "target": row["build_target"]}
            assert service["pull_policy"] == "never"
            assert row["scan_image"] == f"docker:{service['image']}"


def test_upgrades_require_fixed_package_versions() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    postgres, proxy, ollama = dockerfile.split("FROM ")[1:4]
    for stage, package in [(postgres, "krb5-libs>=1.22.5-r0"), (proxy, "zlib>=1.4-r0")]:
        assert "apk upgrade --no-cache" in stage
        assert f"&& apk info -e '{package}'" in stage
    assert "apt-get update -o APT::Update::Error-Mode=any" in ollama
    assert "--only-upgrade" in ollama and "perl-base dpkg passwd login libc6 libc-bin libexpat1" in ollama
    for package, version in (
        ("perl-base", "5.38.2-3.2ubuntu0.9"),
        ("libc6", "2.39-0ubuntu8.14"),
        ("libc-bin", "2.39-0ubuntu8.14"),
        ("libexpat1", "2.6.1-2ubuntu0.10"),
    ):
        query = f"dpkg-query -W -f='${{Version}}' {package}"
        assert f'&& dpkg --compare-versions "$({query})" ge {version}' in ollama
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    assert services["ollama"]["image"] == "localhost/ctiparsor-ollama:0.40.25-r3"


def test_runtime_http_client_backport_is_pinned_and_guarded() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime = dockerfile.split(" AS runtime-base\n", 1)[1].split("\nFROM ", 1)[0]
    assert re.search(
        r"ADD --checksum=sha256:[a-f0-9]{64} https://raw\.githubusercontent\.com/python/cpython/"
        r"[a-f0-9]{40}/Lib/http/client\.py /tmp/http-client\.py", runtime,
    )
    patch = runtime.split("if sys.version_info[:3] == (3, 14, 11):", 1)[1].split("\npatch.unlink()", 1)[0]
    assert patch.index("hashlib.sha256(client.read_bytes())") < patch.index("client.write_bytes(patch.read_bytes())")
    assert 'glob("client.*.pyc")' in patch and "cached.unlink()" in patch
    check = runtime.split("\npatch.unlink()", 1)[1]
    assert "HTTPResponse(Socket(lengths))" in check and "except HTTPException:" in check
    assert "Conflicting Content-Length accepted" in check


def test_prometheus_build_pins_sources_and_replaces_both_binaries() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    builder = dockerfile.split(" AS prombuild\n", 1)[1].split("\nFROM ", 1)[0]
    version = sci._patched_bases(ROOT)["prometheus"].tag.removeprefix("v")
    archives = re.findall(r"^ADD --checksum=sha256:[a-f0-9]{64} https://(\S+)", builder, re.M)
    assert len(archives) == 2
    project = "github.com/prometheus/prometheus"
    revision = archives[0].removeprefix(f"codeload.{project}/tar.gz/")
    assert re.fullmatch(r"[a-f0-9]{40}", revision)
    assert archives[1] == f"{project}/releases/download/v{version}/prometheus-web-ui-{version}.tar.gz"
    assert f"version.Version={version} " in builder and f"version.Revision={revision}" in builder
    assert "GOTOOLCHAIN=local" in builder and "-require=golang.org/x/net@v0.64.0" in builder
    assert "go build -mod=readonly" in builder and "-tags netgo,builtinassets" in builder
    assert "-o /out/ ./cmd/prometheus ./cmd/promtool" in builder
    assert " AS prometheus\nCOPY --from=prombuild /out/ /bin/" in dockerfile


@pytest.mark.parametrize(("before", "after"), [
    (" AS postgres", " AS unknown"),
    (" AS prombuild", " AS postgres"),
    (" AS grafanaplugins", " AS grafana"),
    ("FROM golang:", "FROM other/golang:"),
    ("-bookworm@sha256:", "-bookworm@sha512:"),
    ("-distroless@sha256:", "-distroless@sha512:"),
    ("-distroless-slim@sha256:", "0-distroless-slim@sha256:"),
    ("    target: prometheus", "    target: prombuild"),
    ("    target: grafana", "    target: grafanaplugins"),
    (" AS proxy", " AS ollama"),
    ("FROM postgres:", "FROM other:"),
    ("@sha256:", "@sha512:"),
    ("FROM nginx:", "FROM --platform=linux/amd64 nginx:"),
    ("    target: proxy", "    target: postgres"),
    ("    target: proxy", "    args: {}"),
    ("  pull_policy: never", "  pull_policy: always"),
    ("  proxy:\n", "  renamed:\n"),
])
def test_unrecognised_builds_cannot_silently_disappear(tmp_path: Path, before: str, after: str) -> None:
    patched = tmp_path / "docker/patched"
    patched.mkdir(parents=True)
    compose = COMPOSE.read_text(encoding="utf-8")
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    assert before in compose or before in dockerfile
    (tmp_path / "compose.yaml").write_text(compose.replace(before, after), encoding="utf-8")
    (patched / "Dockerfile").write_text(dockerfile.replace(before, after), encoding="utf-8")
    with pytest.raises(sci.InventoryError):
        sci.discover_compose_images(tmp_path, sources=(("compose.yaml", None, "production"),))


def test_workflow_builds_only_requested_stage_before_scanning() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))
    for event in ("pull_request", "push"):
        assert "docker/patched/**" in triggers[event]["paths"]
    steps = workflow["jobs"]["scan"]["steps"]
    build = next(s for s in steps if "docker build " in s.get("run", ""))
    grype = next(s for s in steps if s.get("id") == "grype")
    assert steps.index(build) < steps.index(grype)
    assert build["if"] == "matrix.build_target != ''"
    assert build["env"] == {"TARGET": "${{ matrix.build_target }}", "SCAN_IMAGE": "${{ matrix.scan_image }}"}
    assert "${{" not in build["run"] and not build.get("continue-on-error")
    assert 'docker build --platform linux/amd64 --target "$TARGET"' in build["run"]
    assert '--tag "${SCAN_IMAGE#docker:}" --load docker/patched' in build["run"]
    assert grype["with"]["image"] == "${{ matrix.scan_image }}"


def test_dependabot_tracks_patched_bases_without_postgres_major_upgrade() -> None:
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    entry = next(item for item in config["updates"] if item.get("directory") == "/docker/patched")
    assert entry["package-ecosystem"] == "docker" and entry["schedule"]["interval"] == "weekly"
    assert {"dependency-name": "postgres", "update-types": ["version-update:semver-major"]} in entry["ignore"]


@pytest.mark.parametrize(("active", "config_rc", "build_rc", "expected", "status"), [
    ("app\nworker\npostgres\ncapture-proxy", 0, 0, "postgres", 0),
    ("proxy\npostgres\nworker\nbackup\nbackup-init", 0, 0, "postgres proxy", 0),
    ("postgres\nollama\napp", 0, 0, "postgres ollama", 0),
    ("ollama\nproxy\npostgres", 0, 0, "postgres proxy ollama", 0),
    ("grafana\npostgres\nprometheus", 0, 0, "postgres prometheus grafana", 0),
    ("proxy\npostgres-old", 0, 0, "", 1),
    ("postgres", 3, 0, "", 3),
    ("postgres", 0, 4, "postgres", 4),
])
def test_connected_rebuild_only_refreshes_active_services(
    tmp_path: Path, active: str, config_rc: int, build_rc: int, expected: str, status: int,
) -> None:
    docker = tmp_path / "docker"
    docker.write_text("""#!/bin/sh
echo "$*" >> calls
case "$*" in
    "compose config --services") echo "$ACTIVE"; exit "$CONFIG_RC" ;;
    "compose build --no-cache "*) exit "$BUILD_RC" ;;
    *) exit 99 ;;
esac
""", encoding="utf-8")
    docker.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", ACTIVE=active,
               CONFIG_RC=str(config_rc), BUILD_RC=str(build_rc))
    result = subprocess.run(["bash", str(ROOT / "scripts/rebuild_service_images.sh")],
                            cwd=tmp_path, env=env, check=False)
    assert result.returncode == status
    calls = ["compose config --services"]
    if expected:
        calls.append(f"compose build --no-cache {expected}")
    assert (tmp_path / "calls").read_text(encoding="utf-8").splitlines() == calls
