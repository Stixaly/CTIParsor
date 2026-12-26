#!/usr/bin/env python3
"""Read the last run of each dependency check for scripts/dependency_dashboard.py (#1468).

Writes the JSON file its ``--github-snapshot`` option reads: for each ecosystem, when its
check last passed on ``main``, on which commit, the page of that run, and how many
Dependabot pull requests are open.  It reads the GitHub API of one repository with
``GITHUB_TOKEN`` (``actions: read``, ``pull-requests: read``): no log, no artifact, no
alert, so the snapshot holds only what the pages of a public repository already show.

A check that cannot be read is written down as an error of its ecosystem, with its cause.
The script then still exits 0: the dashboard shows it as ``collection_failed``.

    python scripts/dependency_snapshot.py --repo owner/name --out snapshot.json
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

API = "https://api.github.com"
_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
# A pull request from a fork can come from a branch named `main`: only these events run on ours.
_MAIN_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})
_FAILED = frozenset({"failure", "timed_out", "startup_failure", "action_required"})
_SCHEDULED = frozenset({"schedule"})
_PER_PAGE = 100
_RUNS_READ = 20
# The branch of a Dependabot pull request names its package manager.  Python is absent:
# Dependabot does not manage its locks.
_DEPENDABOT = {
    "frontend": ("dependabot/npm_and_yarn/",),
    "container-images": ("dependabot/docker/", "dependabot/docker_compose/"),
    "github-actions": ("dependabot/github_actions/",),
}


@dataclass(frozen=True)
class Check:
    """The jobs that check one ecosystem.  `fails_on_findings`: whether they fail when they find
    something.  When they do not, a success says that they ran, not that nothing was found.
    `scheduled_only`: whether only a scheduled run does the whole check."""
    workflow: str
    job_prefix: str
    fails_on_findings: bool
    scheduled_only: bool = False


CHECKS: dict[str, Check] = {
    "python": Check("ci.yml", "Dependency audit", True),
    "frontend": Check("ci.yml", "Dependency audit", True),
    "container-images": Check("third-party-image-scans.yml", "Scan ", False),
    "github-actions": Check("codeql.yml", "CodeQL (actions)", False),
    # A push, or a run started by hand in its default mode, compares nothing with upstream:
    # it must not hide a weekly run that failed.
    "nlp-models": Check("nlp-models-check.yml", "Audit NLP model", True, scheduled_only=True),
    # It fails on the ATT&CK files only: the rule corpora are listed, not checked.
    "cti-corpora": Check("cti-corpora-integrity.yml", "Audit ATT&CK tracks", False),
}

Fetch = Callable[[str], Any]


def fetch_json(path: str) -> Any:
    """GET one path of the GitHub API, with GITHUB_TOKEN when it is set."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ctiparsor-dependency-snapshot"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"{API}{path}", headers=headers)  # noqa: S310 — the host is API, a constant
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 — the host is API, a constant
        return json.load(response)


def _outcome(jobs: list[dict[str, Any]]) -> str | None:
    """success or failure of a check's jobs; None when they say neither (skipped, cancelled)."""
    conclusions = [job.get("conclusion") for job in jobs]
    if any(c in _FAILED for c in conclusions):
        return "failure"
    return "success" if conclusions and all(c == "success" for c in conclusions) else None


def read_check(repo: str, check: Check, fetch: Fetch) -> dict[str, Any]:
    """The snapshot entry of one check: its last success on main, and an error when its last
    run did not pass.  Empty when no run of main says anything."""
    runs = fetch(f"/repos/{repo}/actions/workflows/{check.workflow}/runs"
                 f"?branch=main&status=completed&per_page={_RUNS_READ}"
                 + ("&event=schedule" if check.scheduled_only else ""))["workflow_runs"]
    entry: dict[str, Any] = {}
    for run in runs:
        if run.get("event") not in (_SCHEDULED if check.scheduled_only else _MAIN_EVENTS):
            continue
        listed = fetch(f"/repos/{repo}/actions/runs/{int(run['id'])}/jobs?per_page={_PER_PAGE}")
        if listed["total_count"] > len(listed["jobs"]):
            raise ValueError("more jobs than one page holds")
        jobs = [job for job in listed["jobs"]
                if str(job.get("name", "")).startswith(check.job_prefix)]
        outcome = _outcome(jobs)
        page = f"https://github.com/{repo}/actions/runs/{int(run['id'])}"
        if outcome == "failure" and "error" not in entry:
            entry["error"] = (f"The last run of {check.workflow} on main did not pass: "
                              f"it found something or could not run, see {page}")
        elif outcome == "success":
            entry["last_success_at"] = max(str(job["completed_at"]) for job in jobs)
            entry["analyzed_revision"] = str(run["head_sha"])
            entry["run_url"] = page
            entry["findings_reported"] = check.fails_on_findings
            break
    return entry


def pending_updates(repo: str, fetch: Fetch) -> dict[str, int]:
    """How many Dependabot pull requests are open, for each ecosystem it manages."""
    pulls = fetch(f"/repos/{repo}/pulls?state=open&per_page={_PER_PAGE}")
    if len(pulls) >= _PER_PAGE:
        raise ValueError("more pull requests than one page holds")
    branches = [str(pull["head"]["ref"]) for pull in pulls if pull["user"]["login"] == "dependabot[bot]"]
    return {eco: sum(branch.startswith(prefixes) for branch in branches) for eco, prefixes in _DEPENDABOT.items()}


#: What reading the API can raise: the network, an HTTP error, an answer of another shape.
_UNREADABLE = (OSError, http.client.HTTPException, ValueError, KeyError, TypeError)


def _cause(exc: BaseException) -> str:
    return f"HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__


def build_snapshot(repo: str, fetch: Fetch = fetch_json) -> dict[str, Any]:
    """The snapshot of every ecosystem; a check that cannot be read has its cause in `error`."""
    seen: dict[Check, dict[str, Any]] = {}
    for check in CHECKS.values():
        if check in seen:
            continue
        try:
            seen[check] = read_check(repo, check, fetch)
        except _UNREADABLE as exc:
            seen[check] = {"error": f"The runs of {check.workflow} could not be read ({_cause(exc)})"}
    ecosystems = {eco: dict(seen[check]) for eco, check in CHECKS.items()}
    snapshot: dict[str, Any] = {"ecosystems": ecosystems}
    try:
        for eco, count in pending_updates(repo, fetch).items():
            ecosystems[eco]["pending_updates"] = count
    except _UNREADABLE as exc:
        # The checks are still readable: only this column stays n/a, and the summary says why.
        snapshot["error"] = f"the pending updates could not be read ({_cause(exc)})"
    return snapshot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Snapshot of the dependency checks' last runs (#1468).")
    parser.add_argument("--repo", default=os.getenv("GITHUB_REPOSITORY", ""), help="owner/name")
    parser.add_argument("--out", type=Path, required=True, help="The JSON file to write.")
    args = parser.parse_args(argv)
    if not _REPO_RE.fullmatch(args.repo):
        print(f"ERROR: --repo must be owner/name, not {args.repo!r}", file=sys.stderr)
        return 2
    snapshot = build_snapshot(args.repo)
    args.out.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    for eco, entry in snapshot["ecosystems"].items():
        print(f"{eco}: {entry.get('error') or entry.get('last_success_at') or 'no run on main'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
