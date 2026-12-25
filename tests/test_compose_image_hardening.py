"""The third-party images of compose.yaml: pinned, unprivileged, and in step with what uses them (#1465)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PATCHED = ("postgres", "proxy", "ollama", "prometheus", "grafana")
SERVICES = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))["services"]


def _owner(entry: str) -> str | None:
    found = re.search(r"uid=(\d+),gid=(\d+)", entry)
    return f"{found[1]}:{found[2]}" if found else None


def test_the_database_upgrade_exports_with_the_image_the_stack_runs() -> None:
    script = (ROOT / "scripts" / "db_upgrade.sh").read_text(encoding="utf-8")
    pinned = re.search(r'18\) echo "(\S+)"', script)
    assert pinned
    assert {SERVICES[name]["image"] for name in ("postgres", "backup", "backup-init")} == {pinned[1]}


@pytest.mark.parametrize("cached", [True, False])
def test_upgrade_builds_missing_local_postgres_before_first_run(tmp_path: Path, cached: bool) -> None:
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/db_upgrade.sh", tmp_path / "scripts")
    shutil.copy(ROOT / "compose.yaml", tmp_path)
    (tmp_path / ".secrets").mkdir()
    (tmp_path / ".secrets/db_password").write_text("test", encoding="utf-8")
    docker = tmp_path / "docker"
    docker.write_text("""#!/usr/bin/env bash
echo "$*" >> calls
case "$*" in
    "image inspect "*) exit "$INSPECT" ;;
    "volume inspect "*) exit 1 ;;
    "run "*"PG_MAJOR"*) echo 18 ;;
esac
""", encoding="utf-8")
    docker.chmod(0o755)
    done = subprocess.run(["bash", "scripts/db_upgrade.sh"], cwd=tmp_path, text=True, capture_output=True,
                          env={"PATH": f"{tmp_path}:{os.environ['PATH']}", "INSPECT": "0" if cached else "1"},
                          timeout=30)
    assert done.returncode == 0, done.stderr
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    build = "compose -p ctiparsor build postgres"
    run = next(line for line in calls if line.startswith("run "))
    assert "--pull=never" in run and SERVICES["postgres"]["image"] in run
    assert (build in calls) is not cached
    if not cached:
        assert calls.index(build) < calls.index(run)


def test_the_two_proxies_run_unprivileged_and_own_the_directories_they_write() -> None:
    for name, written in (("proxy", {"/run", "/var/cache/nginx"}),
                          ("capture-proxy", {"/run", "/var/spool/squid", "/var/log/squid"})):
        service = SERVICES[name]
        assert service["user"].split(":")[0] not in ("0", "root"), name
        assert service["read_only"] is True and service["cap_drop"] == ["ALL"], name
        owners = {entry.split(":")[0]: _owner(entry) for entry in service["tmpfs"]}
        assert {path: owners.get(path) for path in written} == dict.fromkeys(written, service["user"]), name


def test_the_egress_filter_needs_no_shell() -> None:
    """Its image has no bash or curl: a check through one would fail whatever Squid does."""
    service = SERVICES["capture-proxy"]
    assert service["entrypoint"][0] == "/usr/sbin/squid-gnutls"
    assert "/etc/squid/squid.conf" in service["entrypoint"]
    check = service["healthcheck"]["test"]
    assert check[:4] == ["CMD", service["entrypoint"][0], "-k", "check"]


def test_the_offline_scripts_recognise_the_tls_proxy_image() -> None:
    """The air-gap check and the install's closing advice look for it by name."""
    name = SERVICES["proxy"]["image"].split(":")[0] + ":"
    check = (ROOT / "scripts" / "check_offline_images.sh").read_text(encoding="utf-8")
    advice = (ROOT / "scripts" / "offline_lib_docker.sh").read_text(encoding="utf-8")
    assert f"grep -q '^{name}' <<< \"$WITH_PROXY_LIST\"" in check
    assert f'" ${{BUNDLE_IMAGES:-}} " == *" {name}"*' in advice
    assert '" ${BUNDLE_IMAGES:-} " == *" nginx:"*' in advice


def test_bundle_and_candidate_build_patched_services_before_use() -> None:
    package = (ROOT / "scripts/package_offline_docker.sh").read_text(encoding="utf-8")
    for service in PATCHED:
        assert package.index(f"build --no-cache {service}") < package.index("offline_docker_save_images")
        assert f"pull {service}" not in package
    candidate = (ROOT / "scripts/check_opencti_candidate.sh").read_text(encoding="utf-8")
    checkout = candidate.split("CHECKOUT_FILES=", 1)[1].split("STARTED=", 1)[0]
    assert "docker/patched/Dockerfile" in checkout
    assert package.index("offline_check_patched_override") < package.index("docker compose build app worker")
    start = candidate.index('"${CANDIDATE[@]}" up -d --no-build --pull never app worker')
    assert candidate.index('"${CANDIDATE[@]}" build postgres') < start
    assert candidate.index('"${CANDIDATE[@]}" pull --quiet --policy missing capture-proxy') < start


@pytest.mark.parametrize(("missing", "status"), [("", 0), *((service, 1) for service in PATCHED)])
def test_offline_load_requires_local_images_without_building(tmp_path: Path, missing: str, status: int) -> None:
    shutil.copy(ROOT / "compose.yaml", tmp_path)
    script = """
source "$1"
shift
docker() {
    echo "$*" >> calls
    if [[ "$*" == "compose config --services" ]]; then echo postgres; return; fi
    [[ "$1 $2" == "image inspect" && "$3" != "$MISSING" ]]
}
offline_write_compose_override "$@"
"""
    images = [SERVICES[name]["image"] for name in PATCHED]
    result = subprocess.run(["bash", "-ec", script, "bash", str(ROOT / "scripts/offline_lib_docker.sh"), *images],
                            cwd=tmp_path, text=True, capture_output=True, timeout=30,
                            env={**os.environ, "MISSING": SERVICES[missing]["image"] if missing else ""})
    assert result.returncode == status, result.stdout + result.stderr
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert calls.pop(0) == "compose config --services"
    assert all(call.startswith("image inspect ") for call in calls)
    if not missing:
        assert set(calls) == {f"image inspect {image}" for image in images}


@pytest.mark.parametrize(("active", "included", "config_rc", "error"), [
    ("postgres", (), 0, ""),
    ("postgres", ("prometheus",), 0, "absent from this bundle"),
    ("postgres", ("grafana",), 0, "absent from this bundle"),
    ("postgres\nprometheus\ngrafana", (), 0, "absent from this bundle"),
    ("postgres\nprometheus\ngrafana", ("prometheus", "grafana"), 0, ""),
    ("postgres", (), 3, "docker compose config --services failed"),
])
def test_offline_monitoring_pair_required_when_active_or_bundled(
    tmp_path: Path, active: str, included: tuple[str, ...], config_rc: int, error: str,
) -> None:
    shutil.copy(ROOT / "compose.yaml", tmp_path)
    script = """
source "$1"
shift
docker() {
    echo "$*" >> calls
    case "$*" in
        "compose config --services") echo "$ACTIVE"; return "$CONFIG_RC" ;;
        "image inspect "*) return 0 ;;
        *) return 99 ;;
    esac
}
offline_write_compose_override "$@"
"""
    images = [SERVICES[name]["image"] for name in ("postgres", *included)]
    result = subprocess.run(["bash", "-ec", script, "bash", str(ROOT / "scripts/offline_lib_docker.sh"), *images],
                            cwd=tmp_path, text=True, capture_output=True, timeout=30,
                            env={**os.environ, "ACTIVE": active, "CONFIG_RC": str(config_rc)})
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert calls.pop(0) == "compose config --services"
    assert result.returncode == int(bool(error)), result.stdout + result.stderr
    if error:
        assert error in result.stderr
        if config_rc:
            assert not calls
    else:
        assert set(calls) == {f"image inspect {image}" for image in images}


@pytest.mark.parametrize("service", [*PATCHED, "backup", "backup-init"])
def test_generated_override_cannot_restore_an_unpatched_service(tmp_path: Path, service: str) -> None:
    shutil.copy(ROOT / "compose.yaml", tmp_path)
    override = tmp_path / "compose.override.yaml"
    stale = ("# Written by setup.sh --offline (scripts/offline_lib_docker.sh) — "
             "the classic image store keeps no registry digest after docker load.\n"
             f"services:\n  {service}:\n    image: upstream:old\n")
    override.write_text(stale, encoding="utf-8")
    script = 'source "$1"; docker() { echo "unexpected docker"; }; offline_write_compose_override "$2"'
    result = subprocess.run(["bash", "-ec", script, "bash", str(ROOT / "scripts/offline_lib_docker.sh"),
                             SERVICES["postgres"]["image"]], cwd=tmp_path, text=True, capture_output=True, timeout=30)
    assert result.returncode == 1 and "overrides locally patched services" in result.stderr
    assert "unexpected docker" not in result.stdout
    connected = subprocess.run(["bash", str(ROOT / "scripts/rebuild_service_images.sh")],
                               cwd=tmp_path, text=True, capture_output=True, timeout=30)
    assert connected.returncode == 1 and "overrides locally patched services" in connected.stderr
    assert override.read_text(encoding="utf-8") == stale


@pytest.mark.parametrize(("active", "flags", "expected"), [
    ("", "", ["postgres"]),
    ("proxy", "", ["postgres", "proxy"]),
    ("monitoring", "proxy", ["postgres", "proxy", "prometheus", "grafana"]),
    ("ollama", "proxy", ["postgres", "ollama", "proxy"]),
    ("proxy ollama", "proxy ollama", ["postgres", "ollama", "proxy"]),
])
def test_packaging_builds_union_of_active_and_requested_profiles_once(
    tmp_path: Path, active: str, flags: str, expected: list[str]
) -> None:
    package = (ROOT / "scripts/package_offline_docker.sh").read_text(encoding="utf-8")
    prepare = package[package.index("IMAGES_LIST="):package.index("offline_docker_save_images")]
    script = """
source "$1"
docker() {
    echo "$*" >> calls
    case "$*" in
        "compose config --images")
            echo "$POSTGRES"
            if [[ "$ACTIVE" == *proxy* ]]; then echo "$PROXY"; fi
            if [[ "$ACTIVE" == *ollama* ]]; then echo "$OLLAMA"; fi
            if [[ "$ACTIVE" == *monitoring* ]]; then echo "$PROMETHEUS"; echo "$GRAFANA"; fi ;;
        "compose --profile proxy config --images") echo "$PROXY" ;;
        "compose --profile ollama config --images") echo "$OLLAMA" ;;
    esac
}
""" + prepare
    env = {"PATH": os.environ["PATH"], "ACTIVE": active, "WITH_PROXY": str("proxy" in flags).lower(),
           "WITH_LLM": str("ollama" in flags).lower(), "CTI_DB_USER": "test", "CTI_DB_NAME": "test",
           **{name.upper(): SERVICES[name]["image"] for name in PATCHED}}
    result = subprocess.run(["bash", "-euc", script, "bash", str(ROOT / "scripts/offline_lib_docker.sh")],
                            cwd=tmp_path, text=True, capture_output=True, env=env, timeout=30)
    assert result.returncode == 0, result.stderr
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert [line.split()[-1] for line in calls if "build --no-cache" in line] == expected
