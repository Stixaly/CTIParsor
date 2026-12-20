"""A new commit on a pull request cancels the CI runs of the commit it replaces.

Only there: a run on main publishes the image, so it must never be cancelled,
nor dropped while it waits behind another run of its concurrency group.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


@pytest.mark.parametrize("name", ["ci.yml", "codeql.yml", "fuzz.yml"])
def test_only_pull_request_runs_are_cancelled(name: str) -> None:
    concurrency = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["concurrency"]
    # The run id is unique: outside a pull request, no two runs share a group.
    assert concurrency == {
        "group": "${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }
