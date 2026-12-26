"""The runs the dependency dashboard is built from (scripts/dependency_snapshot.py, #1468)."""
from __future__ import annotations

import http.client
import importlib.util
import json
import sys
import urllib.error
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"_1468_{name}", ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module      # dataclasses look their module up there
    spec.loader.exec_module(module)
    return module


snapshot = _load("dependency_snapshot")
dashboard = _load("dependency_dashboard")
NOW = datetime(2026, 12, 26, 12, tzinfo=UTC)
REPO = "owner/name"


def _run(number: int, event: str = "push") -> dict:
    return {"id": number, "event": event, "head_sha": f"{number:040x}"}


def _job(name: str, conclusion: str, at: str = "2026-12-25T10:00:00Z") -> dict:
    return {"name": name, "conclusion": conclusion, "completed_at": at}


def _pull(branch: str, login: str = "dependabot[bot]") -> dict:
    return {"head": {"ref": branch}, "user": {"login": login}}


def _github(runs: list[dict], jobs: dict[int, list[dict]], pulls: list[dict] | None = None):
    def fetch(path: str):
        if "/workflows/" in path:
            return {"workflow_runs": runs}
        if "/pulls?" in path:
            return pulls or []
        found = jobs[int(path.split("/runs/")[1].split("/")[0])]
        return {"total_count": len(found), "jobs": found}
    return fetch


AUDIT = snapshot.CHECKS["python"]


def test_a_check_gives_its_last_success_and_the_page_of_the_run():
    fetch = _github([_run(7)], {7: [_job("Dependency audit (pip-audit)", "success"), _job("Fast tests", "failure")]})
    assert snapshot.read_check(REPO, AUDIT, fetch) == {
        "last_success_at": "2026-12-25T10:00:00Z", "analyzed_revision": f"{7:040x}",
        "run_url": "https://github.com/owner/name/actions/runs/7", "findings_reported": True}


def test_a_failed_last_run_is_an_error_and_keeps_the_last_success():
    fetch = _github([_run(9), _run(8), _run(7)], {
        9: [_job("Dependency audit", "failure")], 8: [_job("Dependency audit", "failure")],
        7: [_job("Dependency audit", "success")]})
    entry = snapshot.read_check(REPO, AUDIT, fetch)
    assert entry["error"].endswith("/actions/runs/9")
    assert entry["run_url"].endswith("/actions/runs/7")


@pytest.mark.parametrize("conclusion", ["cancelled", "skipped", None])
def test_a_run_that_says_nothing_is_passed_over(conclusion):
    fetch = _github([_run(9), _run(7)], {
        9: [_job("Dependency audit", conclusion)], 7: [_job("Dependency audit", "success")]})
    entry = snapshot.read_check(REPO, AUDIT, fetch)
    assert "error" not in entry and entry["run_url"].endswith("/7")


def test_a_pull_request_from_a_fork_named_main_is_not_ours():
    fetch = _github([_run(9, "pull_request")], {9: [_job("Dependency audit", "success")]})
    assert snapshot.read_check(REPO, AUDIT, fetch) == {}


def test_a_push_does_not_hide_a_weekly_model_check_that_failed():
    """A push runs the offline part alone: green, it says nothing about the upstream drift."""
    check = snapshot.CHECKS["nlp-models"]
    name = check.job_prefix
    fetch = _github([_run(9), _run(8, "schedule")], {9: [_job(name, "success")], 8: [_job(name, "failure")]})
    entry = snapshot.read_check(REPO, check, fetch)
    assert entry["error"].endswith("/actions/runs/8") and "last_success_at" not in entry


def test_a_run_with_more_jobs_than_read_is_not_a_success():
    def fetch(path):
        if "/workflows/" in path:
            return {"workflow_runs": [_run(7)]}
        return {"total_count": 101, "jobs": [_job("Dependency audit", "success")]}

    with pytest.raises(ValueError):
        snapshot.read_check(REPO, AUDIT, fetch)


def test_the_open_dependabot_pull_requests_are_the_pending_updates():
    fetch = _github([], {}, [_pull("dependabot/npm_and_yarn/frontend/a"), _pull("dependabot/docker_compose/b"),
                             _pull("dependabot/docker/c"), _pull("dependabot/github_actions/d", "someone")])
    ecosystems = snapshot.build_snapshot(REPO, fetch)["ecosystems"]
    assert {eco: entry.get("pending_updates") for eco, entry in ecosystems.items()} == {
        "python": None, "frontend": 1, "container-images": 2, "github-actions": 0,
        "nlp-models": None, "cti-corpora": None}


def test_unreadable_updates_leave_the_checks_and_say_why():
    good = _github([], {})

    def fetch(path):
        if "/pulls?" in path:
            raise http.client.IncompleteRead(b"")
        return good(path)

    built = snapshot.build_snapshot(REPO, fetch)
    assert built["error"] == "the pending updates could not be read (IncompleteRead)"
    assert set(built["ecosystems"]) == set(dashboard.ECOSYSTEM_ORDER)


@pytest.mark.parametrize(("exc", "cause"), [
    (urllib.error.HTTPError("https://api.github.com/x", 403, "secret detail", {}, None), "HTTP 403"),
    (TimeoutError("slow"), "TimeoutError"),
    (http.client.IncompleteRead(b""), "IncompleteRead"),
])
def test_an_unreadable_check_says_why_and_the_others_go_on(exc, cause):
    good = _github([_run(7, "schedule")], {7: [_job(snapshot.CHECKS["nlp-models"].job_prefix, "success")]})

    def fetch(path):
        if "/ci.yml/" in path:
            raise exc
        return good(path)

    ecosystems = snapshot.build_snapshot(REPO, fetch)["ecosystems"]
    assert ecosystems["python"]["error"] == ecosystems["frontend"]["error"] == (
        f"The runs of ci.yml could not be read ({cause})")
    assert ecosystems["nlp-models"]["last_success_at"]


def test_every_ecosystem_of_the_dashboard_has_a_check_that_exists():
    assert tuple(snapshot.CHECKS) == dashboard.ECOSYSTEM_ORDER
    import yaml
    for check in snapshot.CHECKS.values():
        assert check.job_prefix
        workflow = yaml.safe_load((ROOT / ".github/workflows" / check.workflow).read_text(encoding="utf-8"))
        names = [str(job.get("name", "")) for job in workflow["jobs"].values()]
        # `CodeQL (actions)` comes from a matrix: only what precedes the expression is in the file.
        assert any(name.split("${{")[0].startswith(check.job_prefix) or
                   ("${{" in name and check.job_prefix.startswith(name.split("${{")[0])) for name in names), check


def test_the_dashboard_built_from_a_snapshot(tmp_path):
    def fetch(path):
        if "/workflows/" in path:
            return {"workflow_runs": [_run(7, "schedule")]}
        if "/pulls?" in path:
            return []
        names = {check.job_prefix for check in snapshot.CHECKS.values()}
        return {"total_count": len(names), "jobs": [_job(name, "success") for name in names]}

    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot.build_snapshot(REPO, fetch)), encoding="utf-8")
    built = dashboard.build_dashboard(ROOT, github_snapshot_path=path, now=NOW, offline=True)
    status = {eco["ecosystem"]: (eco["status"], eco["findings_count"]) for eco in built["ecosystems"]}
    assert status["python"] == status["nlp-models"] == ("passed_clean", 0)
    # These succeed whatever they find, or part of it: never shown as clean.
    assert {status[eco] for eco in ("container-images", "github-actions", "cti-corpora")} == {
        ("ran_findings_elsewhere", None)}
    text = dashboard.format_markdown(built)
    assert text.count("[run](https://github.com/owner/name/actions/runs/7)") == 6
    assert text.count(f"`{7:040x}`"[:13]) == 6


def test_the_dashboard_shows_the_cause_and_refuses_a_link_elsewhere(tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps({"ecosystems": {
        "python": {"error": "The runs of ci.yml could not be read (HTTP 403)"},
        "frontend": {"last_success_at": "2026-12-25T10:00:00Z", "run_url": "https://evil.test/actions/runs/7"},
    }}), encoding="utf-8")
    built = dashboard.build_dashboard(ROOT, github_snapshot_path=path, now=NOW, offline=True)
    text = dashboard.format_markdown(built)
    assert "- `python`: The runs of ci.yml could not be read (HTTP 403)" in text
    assert "evil.test" not in text


def test_a_bad_repository_name_is_refused(tmp_path, capsys):
    assert snapshot.main(["--repo", "owner/name/../x", "--out", str(tmp_path / "s.json")]) == 2
    assert not (tmp_path / "s.json").exists()
