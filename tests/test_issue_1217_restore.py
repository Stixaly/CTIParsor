"""An air-gapped host restores its volumes with no pull and no network (#1217)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def test_a_volume_is_restored_with_no_pull_and_no_network(tmp_path):
    """The real function, with a `docker` that records its arguments."""
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "docker"
    fake.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{tmp_path}/calls"\n', encoding="utf-8")
    fake.chmod(0o755)
    (tmp_path / "marker.txt").write_text("x", encoding="utf-8")
    with tarfile.open(tmp_path / "volume.tar.gz", "w:gz") as tar:
        tar.add(tmp_path / "marker.txt", arcname="corpora/marker.txt")
    done = subprocess.run(
        ["bash", "-c", 'source "$1"; offline_docker_restore_volume "$2" a-volume volume.tar.gz required', "bash",
         str(REPO / "scripts" / "offline_lib_docker.sh"), str(tmp_path)],
        cwd=REPO, env={"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)},
        capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    [run] = [c for c in calls if c.startswith("run ")]
    assert "--pull never" in run and "--network none" in run
    assert not [c for c in calls if c.startswith("pull")]
