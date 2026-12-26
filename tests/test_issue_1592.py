"""The workflows (#1592): every actions/checkout keeps no credential in the checkout, as
the other workflows of the repository do."""
from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def test_every_checkout_of_every_workflow_persists_no_credentials():
    checkouts = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job in workflow.get("jobs", {}).values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    checkouts.append((path.name, (step.get("with") or {}).get("persist-credentials")))

    assert len(checkouts) > 2
    assert [name for name, persist in checkouts if persist is not False] == []
