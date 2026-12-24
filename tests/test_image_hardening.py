"""The images ship no package manager, Perl, account tool or X server (#1465, ADR-0078).

Static guards on the files. What the images really hold is checked where they
exist: docker/harden.sh fails the build when something is left, and
scripts/docker_smoke.sh looks again inside the running containers."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
HARDEN = (ROOT / "docker" / "harden.sh").read_text(encoding="utf-8")


def _steps(stage: str) -> list[str]:
    """The instructions of a stage, comments dropped and continuations joined."""
    body = re.search(rf"^FROM \S+ AS {stage}\n(.*?)(?=^FROM |\Z)", DOCKERFILE, re.M | re.S)
    assert body, stage
    lines = [line for line in body[1].splitlines() if not line.lstrip().startswith("#")]
    return [step for step in re.sub(r"\\\n", " ", "\n".join(lines)).splitlines() if step.strip()]


@pytest.mark.parametrize("stage", ["api", "worker"])
def test_hardening_is_the_last_root_step(stage: str) -> None:
    steps = _steps(stage)
    assert steps[steps.index("USER ctiparsor") - 1] == "RUN sh /app/docker/harden.sh"


@pytest.mark.parametrize(("stage", "removed"), [("venv-full", "playwright pip"), ("venv-api", "pip")])
def test_the_virtualenvs_ship_without_their_installer(stage: str, removed: str) -> None:
    """Nor, for the worker, Playwright: it never captures a URL, and the driver embeds Node.js."""
    assert _steps(stage)[-1].rstrip().endswith(f"pip uninstall -y -q {removed}")


def test_the_virtual_x_server_leaves_in_the_layer_that_installs_it() -> None:
    step = next(step for step in _steps("api") if "playwright install" in step)
    assert "apt-get purge -y --auto-remove xvfb" in step


@pytest.mark.parametrize("package", ["apt", "perl", "perl-base", "login", "passwd", "mount", "util-linux"])
def test_the_script_names_what_must_go(package: str) -> None:
    assert f"'{package}'" in HARDEN


def test_the_script_fails_the_build_when_something_is_left() -> None:
    after_the_purge = HARDEN[HARDEN.index("chmod a-s"):]
    assert 'command -v "$left"' in after_the_purge
    assert after_the_purge.count("exit 1") == 2


def test_the_smoke_test_checks_both_images() -> None:
    smoke = (ROOT / "scripts" / "docker_smoke.sh").read_text(encoding="utf-8")
    assert "for hardened in in_app in_worker" in smoke
    assert "-perm /6000" in smoke
