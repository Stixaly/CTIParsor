"""CI jobs are bounded and use the image's Node; lock maintenance and settings advice (#1598, #1640, #1663, #1681)."""
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from evaluation import settings_recommender as sr
from scripts import maintain_python_locks as mpl

_ROOT = Path(__file__).resolve().parents[1]
_JOBS = yaml.safe_load((_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]


def test_every_ci_job_has_a_time_limit():
    assert {name for name, job in _JOBS.items() if not 0 < job.get("timeout-minutes", 0) <= 90} == set()


def test_ci_checks_the_frontend_with_the_node_that_builds_the_image():
    image = re.search(r'^ARG NODE_IMAGE="node:(\d+)-', (_ROOT / "Dockerfile").read_text(encoding="utf-8"), re.M)
    versions = {step["with"]["node-version"] for job in _JOBS.values() for step in job["steps"]
                if "node-version" in step.get("with", {})}
    assert image and versions == {image.group(1)}


def _git(cwd, *args, who=mpl.BOT_EMAIL):
    subprocess.run(["git", "-c", "user.name=n", "-c", f"user.email={who}", *args], cwd=cwd, check=True,
                   capture_output=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=cwd, check=True, capture_output=True, text=True)
    return head.stdout.strip()


@pytest.fixture
def clone(tmp_path):
    subprocess.run(["git", "init", "-q", "--bare", str(tmp_path / "origin")], check=True)
    subprocess.run(["git", "clone", "-q", str(tmp_path / "origin"), str(tmp_path / "work")], check=True,
                   capture_output=True)
    return tmp_path / "work"


def _push(clone, who):
    sha = _git(clone, "commit", "-q", "--allow-empty", "-m", "c", who=who)
    _git(clone, "push", "-q", "origin", f"HEAD:refs/heads/{mpl.MAINTENANCE_BRANCH}")
    return sha


def test_the_branch_is_the_bots_until_someone_else_pushes(clone):
    git = mpl.GitClient(clone, "token")
    first = _push(clone, mpl.BOT_EMAIL)
    assert git.branch_tip_is_bots(mpl.MAINTENANCE_BRANCH, first)
    second = _push(clone, "analyst@example.org")
    assert not git.branch_tip_is_bots(mpl.MAINTENANCE_BRANCH, second)
    assert not git.branch_tip_is_bots(mpl.MAINTENANCE_BRANCH, first)      # the branch moved since the SHA was read


def test_the_commit_the_script_pushes_is_recognised_as_its_own(clone):
    (clone / "a.lock").write_text("x", encoding="utf-8")
    git = mpl.GitClient(clone, "token")
    git.commit_and_push_locks(mpl.MAINTENANCE_BRANCH, "locks", ["a.lock"], None)
    sha = git.remote_branch_sha(mpl.MAINTENANCE_BRANCH)
    assert sha and git.branch_tip_is_bots(mpl.MAINTENANCE_BRANCH, sha)
    (clone / "a.lock").write_text("y", encoding="utf-8")
    git.commit_and_push_locks(mpl.MAINTENANCE_BRANCH, "locks", ["a.lock"], sha)      # the check leaves the lease valid
    assert git.remote_branch_sha(mpl.MAINTENANCE_BRANCH) != sha


class _Git:
    def __init__(self, bots):
        self.bots, self.pushes = bots, []

    def remote_branch_sha(self, branch):
        return "a" * 40

    def remote_locks_match(self, branch, paths):
        return False

    def branch_tip_is_bots(self, branch, sha):
        assert sha == "a" * 40
        return self.bots

    def commit_and_push_locks(self, *args):
        self.pushes.append(args)


class _Github:
    repo = "o/r"

    def __init__(self, with_pr):
        self.prs = [{"number": 7, "head": {"ref": mpl.MAINTENANCE_BRANCH, "sha": "a" * 40}}] if with_pr else []
        self.writes = []

    def list_open_prs(self, base):
        return self.prs

    def list_pr_files(self, number):
        return [mpl.LOCK_PATHS[0]]

    def create_pr(self, *args):
        self.writes.append(args)
        return {"number": 8}

    def update_pr(self, *args):
        self.writes.append(args)


@pytest.mark.parametrize("with_pr", [False, True])
@pytest.mark.parametrize("bots", [False, True])
def test_locks_edited_by_hand_are_not_overwritten(with_pr, bots, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    git, github = _Git(bots), _Github(with_pr)
    report = {"status": "ready", "changed": True, "pr_title": "t", "pr_body": "b"}
    assert mpl.publish(report_data=report, github=github, git=git) == 0
    assert (len(git.pushes), len(github.writes)) == ((1, 1) if bots else (0, 0))
    assert ("ends with a commit this workflow did not write" in capsys.readouterr().out) is not bots


def _balanced(f1, duration, tokens, base=(0.5, 100.0, 1000)):
    return sr._objective_score(f1, duration, tokens, *base, "balanced")


def test_balanced_weighs_three_relative_gains():
    assert _balanced(0.5, 100.0, 1000) == 0.0
    assert _balanced(0.55, 100.0, 1000) == pytest.approx(0.05)            # +10 % of the F1, weight 0.50
    assert _balanced(0.5, 90.0, 1000) == pytest.approx(0.025)             # -10 % of the duration, weight 0.25
    assert _balanced(0.45, 85.0, 1000) < 0 < _balanced(0.45, 75.0, 1000)
    assert _balanced(0.2, 100.0, 1000, (0.0, 100.0, 1000)) == 0.5         # no baseline F1 to compare with
