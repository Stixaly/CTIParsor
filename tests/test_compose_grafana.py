"""The Grafana of the `monitoring` profile gets its admin password from the secret file (#1465).

The `distroless` image starts Grafana directly.  The `GF_..__FILE` variables are
expanded by the start script of the other images only: here they are ignored without
an error, and the account stays admin/admin.
"""
from __future__ import annotations

from pathlib import Path

import yaml

COMPOSE = yaml.safe_load((Path(__file__).parents[1] / "compose.yaml").read_text(encoding="utf-8"))
GRAFANA = COMPOSE["services"]["grafana"]


def test_the_password_file_is_read_by_grafana_itself() -> None:
    env = GRAFANA["environment"]
    assert "-distroless@sha256:" in GRAFANA["image"]
    assert not [name for name in env if name.endswith("__FILE")]
    # "$$" is Compose's escape: Grafana receives $__file{...}
    assert env["GF_SECURITY_ADMIN_PASSWORD"] == "$$__file{/run/secrets/grafana_admin_password}"
    assert any(v.split(":")[1] == "/run/secrets/grafana_admin_password" for v in GRAFANA["volumes"])


def test_the_image_keeps_the_prometheus_data_source() -> None:
    """The `slim` variants ship without it, and every panel of the dashboard uses it."""
    assert "slim" not in GRAFANA["image"]
