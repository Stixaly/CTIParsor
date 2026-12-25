"""The images of compose.yaml that something else depends on (#1465).

The Grafana of the `monitoring` profile gets its admin password from the secret file.

The `distroless` image starts Grafana directly.  The `GF_..__FILE` variables are
expanded by the start script of the other images only: here they are ignored without
an error, and the account stays admin/admin.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
COMPOSE = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
GRAFANA = COMPOSE["services"]["grafana"]
DOCKERFILE = (ROOT / "docker/patched/Dockerfile").read_text(encoding="utf-8")


def test_the_password_file_is_read_by_grafana_itself() -> None:
    env = GRAFANA["environment"]
    assert GRAFANA["build"] == {"context": "./docker/patched", "target": "grafana"}
    assert re.search(r"^FROM grafana/grafana:[\d.]+-distroless-slim@sha256:[a-f0-9]{64} AS grafana$", DOCKERFILE, re.M)
    assert not [name for name in env if name.endswith("__FILE")]
    # "$$" is Compose's escape: Grafana receives $__file{...}
    assert env["GF_SECURITY_ADMIN_PASSWORD"] == "$$__file{/run/secrets/grafana_admin_password}"
    assert any(v.split(":")[1] == "/run/secrets/grafana_admin_password" for v in GRAFANA["volumes"])


def test_the_image_keeps_the_prometheus_data_source() -> None:
    """The `slim` variants ship without it, and every panel of the dashboard uses it."""
    stage = DOCKERFILE.split(" AS grafana\n", 1)[1].split("\nFROM ", 1)[0]
    plugin = "/usr/share/grafana/data/plugins-bundled/prometheus/"
    assert [line for line in stage.splitlines() if line and not line.startswith("#")] == [
        f"COPY --from=grafanaplugins {plugin} {plugin}"
    ]


def test_setup_https_finds_the_image_of_the_proxy() -> None:
    """scripts/setup_https.sh runs `nginx -t` in it, and skips the check when it finds none."""
    script = (ROOT / "scripts" / "setup_https.sh").read_text(encoding="utf-8")
    pattern = re.search(r"grep -E '([^']*image:[^']*)' compose.yaml", script)
    assert pattern
    found = re.findall(pattern.group(1).replace("[[:space:]]", r"\s") + r"\S*",
                       (ROOT / "compose.yaml").read_text(encoding="utf-8"), flags=re.M)
    assert [line.split("image:")[1].strip() for line in found] == [COMPOSE["services"]["proxy"]["image"]]
    # Without an address for the upstream, nginx refuses a valid configuration.
    assert "--network none --add-host app:127.0.0.1" in script
