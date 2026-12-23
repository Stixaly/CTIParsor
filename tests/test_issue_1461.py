"""Dependabot sees every compose file of the repository, and each image it is to update (#1461)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
PINNED = re.compile(r"[a-z0-9./_-]+:[A-Za-z0-9][A-Za-z0-9._-]*@sha256:[0-9a-f]{64}")


def _entries() -> list[dict]:
    return yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))["updates"]


@pytest.mark.parametrize("directory", ["/", "/docker/opencti-test", "/docker/oidc-test"])
def test_each_compose_directory_has_one_weekly_entry(directory):
    entries = [e for e in _entries() if e["package-ecosystem"] == "docker-compose" and e["directory"] == directory]
    assert len(entries) == 1 and entries[0]["schedule"] == {"interval": "weekly"}


def test_no_compose_directory_is_left_out():
    listed = subprocess.run(["git", "-c", "safe.directory=*", "ls-files", "*compose*.yaml", "*compose*.yml"],
                            cwd=ROOT, capture_output=True, text=True, check=False)
    if listed.returncode:
        pytest.skip("not a git checkout")
    folders = {"/" + str(Path(f).parent).strip(".") for f in listed.stdout.split() if not f.startswith("tests/")}
    assert "/docker/oidc-test" in folders
    assert folders <= {e["directory"] for e in _entries() if e["package-ecosystem"] == "docker-compose"}


def test_the_postgres_major_is_still_never_proposed():
    root = next(e for e in _entries() if e["package-ecosystem"] == "docker-compose" and e["directory"] == "/")
    assert root["ignore"] == [{"dependency-name": "postgres", "update-types": ["version-update:semver-major"]}]


@pytest.mark.parametrize("stack", ["oidc-test", "opencti-test"])
def test_each_image_of_a_test_stack_has_a_tag_and_a_digest(stack):
    compose = yaml.safe_load((ROOT / "docker" / stack / "compose.yaml").read_text(encoding="utf-8"))
    images = [service["image"] for service in compose["services"].values()]
    assert images and all(PINNED.fullmatch(image) for image in images), images
