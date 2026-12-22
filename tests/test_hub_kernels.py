"""Compiled kernels from the Hugging Face Hub stay off unless the operator asks."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(("preset", "expected"), [(None, "NO"), ("YES", "YES")])
def test_importing_the_pipeline_turns_hub_kernels_off_by_default(preset, expected):
    env = {k: v for k, v in os.environ.items() if k != "USE_HUB_KERNELS"}
    if preset is not None:
        env["USE_HUB_KERNELS"] = preset
    out = subprocess.run([sys.executable, "-c", "import os, pipeline; print(os.environ['USE_HUB_KERNELS'])"],
                         env=env, cwd=_ROOT, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == expected
