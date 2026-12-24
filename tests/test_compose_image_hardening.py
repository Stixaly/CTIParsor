"""The third-party images of compose.yaml: pinned, unprivileged, and in step with what uses them (#1465)."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SERVICES = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))["services"]


def _owner(entry: str) -> str | None:
    found = re.search(r"uid=(\d+),gid=(\d+)", entry)
    return f"{found[1]}:{found[2]}" if found else None


def test_the_database_upgrade_exports_with_the_image_the_stack_runs() -> None:
    script = (ROOT / "scripts" / "db_upgrade.sh").read_text(encoding="utf-8")
    pinned = re.search(r'18\) echo "(\S+)"', script)
    assert pinned
    assert {SERVICES[name]["image"] for name in ("postgres", "backup", "backup-init")} == {pinned[1]}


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
