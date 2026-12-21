"""scripts/check_bundle_registry.py on throwaway repositories."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts.check_bundle_registry import main

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "bundle-registry.yml"


def _git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                           "-c", "commit.gpgsign=false", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    for name in ("one", "two"):
        _git(root, "commit", "-q", "--allow-empty", "-m", name)
    return root


def test_commits_of_the_history_pass(repo, capsys):
    assert main(repo, [_git(repo, "rev-parse", "HEAD~1")[:8], _git(repo, "rev-parse", "HEAD")[:8]]) == 0
    assert "all 2" in capsys.readouterr().out


def test_a_commit_rewritten_by_a_rebase_fails_while_git_still_has_it(repo, capsys):
    old = _git(repo, "rev-parse", "HEAD")[:8]
    _git(repo, "commit", "-q", "--amend", "--allow-empty", "-m", "two, rebased")
    assert main(repo, [old]) == 1
    assert old in capsys.readouterr().err


def test_a_commit_git_does_not_have_fails(repo):
    """What CI sees: the rebased commit was never fetched."""
    assert main(repo, ["deadbeef"]) == 1


def test_a_shallow_clone_is_not_a_pass(repo, tmp_path):
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--depth=1", repo.as_uri(), str(clone))
    assert main(clone, [_git(repo, "rev-parse", "HEAD")[:8]]) == 2


def test_no_repository_is_not_a_pass(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert main(tmp_path, []) == 2


def test_the_workflow_fetches_the_whole_history():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "fetch-depth: 0" in text and "python scripts/check_bundle_registry.py" in text
