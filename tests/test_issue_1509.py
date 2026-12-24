"""The documents and registers #1509 brought back in line with the code."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from pipeline import bundle_revisions
from pipeline.orchestrator import MANDATORY_STAGES, STAGES

ROOT = Path(__file__).resolve().parents[1]


OPTIONAL = [stage for stage in STAGES if stage not in MANDATORY_STAGES]


@pytest.mark.parametrize("document, pattern, stages", [
    ("docs/configuration.md", r"Ids: ([0-9a-z ]+)", OPTIONAL),
    (".env.example", r"comma-separated ids from: ([0-9a-z #\n]+)\.", OPTIONAL),
    ("README.md", r"Stage ids: `([0-9a-z ]+)`", list(STAGES)),
    ("docs/support-policy.md", r"The stage ids\s+are `([0-9a-z ]+)`", list(STAGES)),
])
def test_the_listed_stage_ids_are_the_orchestrator_s(document, pattern, stages):
    found = re.search(pattern, (ROOT / document).read_text(encoding="utf-8"))
    assert found and found.group(1).replace("#", " ").split() == stages


def test_a_bundle_older_than_the_mentions_is_stale_until_a_new_run(monkeypatch):
    """#966 changed what Stages 1 to 3 give: a rebuild alone does not clear it."""
    entry, = (e for e in bundle_revisions.BUNDLE_AFFECTING if e[0] == "d7c41a97")
    assert entry[3] == "extraction"
    monkeypatch.setattr(bundle_revisions, "BUNDLE_AFFECTING", (entry,))
    monkeypatch.setattr(bundle_revisions, "_predates", lambda rev, sha, root: rev == "old")
    assert bundle_revisions.stale_entries("old", build_rev="old") == [entry]
    assert bundle_revisions.stale_entries("old", build_rev="new") == [entry]
    assert bundle_revisions.stale_entries("new", build_rev="new") == []


def test_the_tutorial_is_linked_before_the_contents():
    head, contents, _ = (ROOT / "README.md").read_text(encoding="utf-8").partition("## Contents")
    assert contents and "(docs/tutorial/first-report.md)" in head
