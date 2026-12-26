"""Tests for quarterly Python lock maintenance (#1463).

Every test runs offline with no Docker and no network access.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import maintain_python_locks as mpl
from scripts.audit_locks import LOCKS

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "python-locks-maintenance.yml"
HASH = "    --hash=sha256:" + "0" * 64


def _pin_block(pin: str) -> str:
    return f"{pin} \\\n{HASH}\n"


def _make_repo(tmp_path: Path, *, torch_cpu: str = "2.14.0+cpu", api_a: str = "1.0.0", ci_a: str = "1.0.0",
               ruff: str = "0.17.7", reuse: str = "6.2.0", extra_lock: str | None = None,
               include_diskcache: bool = False, missing_hash: bool = False) -> Path:
    req = tmp_path / "requirements"
    req.mkdir(parents=True, exist_ok=True)
    for manifest in mpl.MANIFEST_FILES:
        (req / manifest).write_text(f"# {manifest}\n", encoding="utf-8")
    (req / "audit-exceptions.toml").write_text("", encoding="utf-8")

    pin_a_hash = "" if missing_hash else f"{HASH}\n"
    full_lines = [
        f"a==1.0.0 \\\n{pin_a_hash}",
        _pin_block("torch==2.14.0 ; sys_platform == 'darwin'"),
        _pin_block("torch==2.14.0+cpu ; sys_platform != 'darwin'"),
    ]
    if include_diskcache:
        full_lines.append(_pin_block("diskcache==5.6.3"))
    (req / "requirements.lock.txt").write_text("".join(full_lines), encoding="utf-8")
    (req / "requirements-torch.lock.txt").write_text(
        _pin_block(f"torch=={torch_cpu} ; sys_platform != 'darwin'"), encoding="utf-8"
    )
    (req / "requirements-api.lock.txt").write_text(_pin_block(f"a=={api_a}"), encoding="utf-8")
    (req / "requirements-ci.lock.txt").write_text(
        "".join([_pin_block(f"a=={ci_a}"), _pin_block(f"ruff=={ruff}"), _pin_block(f"reuse=={reuse}")]),
        encoding="utf-8",
    )
    for lock in LOCKS:
        path = req / lock
        if not path.exists():
            path.write_text(_pin_block("tool==1.0.0"), encoding="utf-8")
    if extra_lock:
        (req / extra_lock).write_text(_pin_block("extra==1.0.0"), encoding="utf-8")

    (tmp_path / ".pre-commit-config.yaml").write_text(
        "repos:\n"
        "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
        f"    rev: {'a' * 40}  # v0.17.7, as requirements/requirements-ci.lock.txt\n"
        "    hooks:\n"
        "      - id: ruff-check\n"
        "  - repo: https://github.com/fsfe/reuse-tool\n"
        f"    rev: {'b' * 40}  # v6.2.0, as requirements/requirements-ci.lock.txt\n"
        "    hooks:\n"
        "      - id: reuse\n",
        encoding="utf-8",
    )
    return tmp_path


class FakeGithub:
    repo = "Stixaly/CTIParsor"

    def __init__(self, open_prs: list[dict[str, Any]] | None = None,
                 pr_files: dict[int, list[str]] | None = None) -> None:
        self.open_prs = open_prs or []
        self.pr_files = pr_files or {}
        self.created: list[dict[str, Any]] = []
        self.updated: list[dict[str, Any]] = []

    def list_open_prs(self, base: str = mpl.BASE_BRANCH) -> list[dict[str, Any]]:
        assert base == mpl.BASE_BRANCH
        return self.open_prs

    def list_pr_files(self, number: int) -> list[str]:
        return self.pr_files.get(number, [])

    def create_pr(self, title: str, body: str, head: str, base: str = mpl.BASE_BRANCH) -> dict[str, Any]:
        entry = {"number": 999, "title": title, "body": body, "head": head, "base": base}
        self.created.append(entry)
        return entry

    def update_pr(self, number: int, title: str, body: str) -> dict[str, Any]:
        entry = {"number": number, "title": title, "body": body}
        self.updated.append(entry)
        return entry


class FakeGit:
    def __init__(self, *, remote_sha: str | None = None, locks_match: bool = False) -> None:
        self.remote_sha = remote_sha
        self.locks_match = locks_match
        self.pushes: list[tuple[str, str, list[str], str | None]] = []

    def remote_branch_sha(self, branch: str) -> str | None:
        assert branch == mpl.MAINTENANCE_BRANCH
        return self.remote_sha

    def remote_locks_match(self, branch: str, lock_paths: Any) -> bool:
        assert branch == mpl.MAINTENANCE_BRANCH
        assert list(lock_paths) == list(mpl.LOCK_PATHS)
        return self.locks_match

    def branch_tip_is_bots(self, branch: str, sha: str) -> bool:
        return True

    def commit_and_push_locks(self, branch: str, message: str, lock_paths: Any,
                              expected_remote_sha: str | None) -> None:
        self.pushes.append((branch, message, list(lock_paths), expected_remote_sha))


# ── Coherence and repository invariants ──────────────────────────────────────


def test_real_repository_locks_and_hooks_are_consistent() -> None:
    assert mpl.check_lock_consistency(ROOT / "requirements", ROOT / ".pre-commit-config.yaml") == []


def test_consistency_catches_api_ci_torch_diskcache_hash_missing_and_extra(tmp_path: Path) -> None:
    clean = _make_repo(tmp_path / "clean")
    assert mpl.check_lock_consistency(clean / "requirements", clean / ".pre-commit-config.yaml") == []

    api_drift = _make_repo(tmp_path / "api", api_a="2.0.0")
    assert any("requirements-api.lock.txt" in p for p in mpl.check_lock_consistency(
        api_drift / "requirements", api_drift / ".pre-commit-config.yaml"))

    ci_drift = _make_repo(tmp_path / "ci", ci_a="2.0.0")
    assert any("requirements-ci.lock.txt" in p for p in mpl.check_lock_consistency(
        ci_drift / "requirements", ci_drift / ".pre-commit-config.yaml"))

    torch_drift = _make_repo(tmp_path / "torch", torch_cpu="2.15.0+cpu")
    assert any("requirements-torch.lock.txt" in p for p in mpl.check_lock_consistency(
        torch_drift / "requirements", torch_drift / ".pre-commit-config.yaml"))

    diskcache = _make_repo(tmp_path / "diskcache", include_diskcache=True)
    assert any("diskcache" in p for p in mpl.check_lock_consistency(
        diskcache / "requirements", diskcache / ".pre-commit-config.yaml"))

    no_hash = _make_repo(tmp_path / "nohash", missing_hash=True)
    assert any("no sha256 hash" in p for p in mpl.check_lock_consistency(
        no_hash / "requirements", no_hash / ".pre-commit-config.yaml"))

    extra = _make_repo(tmp_path / "extra", extra_lock="requirements-extra.lock.txt")
    assert any("requirements-extra.lock.txt" in p for p in mpl.check_lock_consistency(
        extra / "requirements", extra / ".pre-commit-config.yaml"))

    missing = _make_repo(tmp_path / "missing")
    (missing / "requirements" / "requirements-docs.lock.txt").unlink()
    assert any("requirements-docs.lock.txt" in p for p in mpl.check_lock_consistency(
        missing / "requirements", missing / ".pre-commit-config.yaml"))


@pytest.mark.parametrize(("kwargs", "needle"), [
    ({"ruff": "0.18.0"}, "ruff pre-commit hook"),
    ({"reuse": "6.3.0"}, "reuse pre-commit hook"),
])
def test_precommit_hook_drift_is_rejected(tmp_path: Path, kwargs: dict[str, str], needle: str) -> None:
    repo = _make_repo(tmp_path, **kwargs)
    problems = mpl.check_lock_consistency(repo / "requirements", repo / ".pre-commit-config.yaml")
    assert any(needle in p for p in problems), problems


def test_short_precommit_sha_is_rejected() -> None:
    ci_lock = "ruff==0.17.7\nreuse==6.2.0\n"
    config = (
        "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
        "    rev: v0.17.7  # v0.17.7\n"
        "  - repo: https://github.com/fsfe/reuse-tool\n"
        f"    rev: {'b' * 40}  # v6.2.0\n"
    )
    problems = mpl.check_precommit_hooks(config, ci_lock)
    assert any("not a 40-character commit SHA" in p for p in problems)


# ── Prepare phase scenarios ──────────────────────────────────────────────────


def _upgrade_a(root: Path, version: str = "1.1.0") -> None:
    for lock in ("requirements.lock.txt", "requirements-api.lock.txt"):
        path = root / "requirements" / lock
        path.write_text(path.read_text(encoding="utf-8").replace("a==1.0.0", f"a=={version}"), encoding="utf-8")
    ci = root / "requirements" / "requirements-ci.lock.txt"
    ci.write_text(ci.read_text(encoding="utf-8").replace("a==1.0.0", f"a=={version}"), encoding="utf-8")


def test_no_change_run_exits_0_and_never_pushes_or_opens_pr(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    report_path = tmp_path / "report.json"
    code, data = mpl.prepare(
        repo_root=repo,
        report_out=report_path,
        lock_runner=lambda _root: None,
        audit_runner=lambda _req: pytest.fail("audit should not run when nothing changed"),
    )
    assert code == 0
    assert data["status"] == "no_changes" and data["changed"] is False
    assert json.loads(report_path.read_text(encoding="utf-8"))["status"] == "no_changes"

    github = FakeGithub()
    git = FakeGit()
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert git.pushes == [] and github.created == [] and github.updated == []


def test_resolution_conflict_fails_cleanly_without_publishing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    report_path = tmp_path / "report.json"

    def fail(_root: Path) -> None:
        raise mpl.ResolutionError("No solution found; see docs/dependencies.md#manual-recovery")

    code, data = mpl.prepare(repo_root=repo, report_out=report_path, lock_runner=fail)
    assert code == 1 and data["status"] == "resolution_failed"
    assert "manual-recovery" in capsys.readouterr().err

    github = FakeGithub()
    git = FakeGit()
    assert mpl.publish(report_data=data, github=github, git=git) == 1
    assert git.pushes == [] and github.created == [] and github.updated == []


def test_manifest_mutation_blocks_pr(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

    def mutate(root: Path) -> None:
        (root / "requirements" / "requirements.txt").write_text("numpy>=1.24.0,<4\n", encoding="utf-8")

    code, data = mpl.prepare(repo_root=repo, lock_runner=mutate)
    assert code == 1 and data["status"] == "consistency_failed"
    assert any("requirements/requirements.txt" in p for p in data["problems"])


def test_prepare_and_publish_new_pr_with_clean_and_failing_audit(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    code, clean_data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "| Lock | Result |\n|---|---|\n| requirements.lock.txt | ok |\n"),
        run_url="https://github.com/Stixaly/CTIParsor/actions/runs/1",
    )
    assert code == 0 and clean_data["status"] == "ready"
    assert "no auto-merge" in clean_data["pr_body"].lower()
    assert "requirements.lock.txt" in clean_data["pr_body"]
    assert "manual-recovery" in clean_data["pr_body"]

    github = FakeGithub()
    git = FakeGit()
    assert mpl.publish(report_data=clean_data, github=github, git=git) == 0
    assert len(git.pushes) == 1 and git.pushes[0][2] == list(mpl.LOCK_PATHS)
    assert len(github.created) == 1 and github.updated == []

    # Audit failure still prepares/publishes the PR with a warning, and returns exit 1.
    code, fail_data = mpl.prepare(
        repo_root=_make_repo(tmp_path / "fail"),
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (1, "| requirements.lock.txt | FAIL |\n"),
    )
    assert code == 0 and fail_data["audit_exit_code"] == 1
    assert "[!WARNING]" in fail_data["pr_body"]
    github2 = FakeGithub()
    git2 = FakeGit()
    assert mpl.publish(report_data=fail_data, github=github2, git=git2) == 1
    assert len(github2.created) == 1


# ── Publish phase: existing PR, duplicates, manual edits, dry-run ────────────


def test_rerun_updates_existing_pr_instead_of_creating_duplicate(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    head_sha = "c" * 40
    github = FakeGithub(
        open_prs=[{"number": 42, "head": {"ref": mpl.MAINTENANCE_BRANCH, "sha": head_sha}}],
        pr_files={42: list(mpl.LOCK_PATHS)},
    )
    git = FakeGit(remote_sha=head_sha, locks_match=False)
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert len(git.pushes) == 1 and git.pushes[0][3] == head_sha
    assert github.created == [] and len(github.updated) == 1 and github.updated[0]["number"] == 42


def test_rerun_skips_push_when_existing_pr_already_matches(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    github = FakeGithub(
        open_prs=[{"number": 42, "head": {"ref": mpl.MAINTENANCE_BRANCH, "sha": "d" * 40}}],
        pr_files={42: list(mpl.LOCK_PATHS)},
    )
    git = FakeGit(remote_sha="d" * 40, locks_match=True)
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert git.pushes == [] and github.created == [] and github.updated == []


def test_rerun_preserves_manual_edits_on_existing_pr(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    github = FakeGithub(
        open_prs=[{"number": 42, "head": {"ref": mpl.MAINTENANCE_BRANCH, "sha": "e" * 40}}],
        pr_files={42: [*mpl.LOCK_PATHS, ".pre-commit-config.yaml"]},
    )
    git = FakeGit(remote_sha="e" * 40, locks_match=False)
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert git.pushes == [] and github.created == [] and github.updated == []


def test_conflicting_open_pr_prevents_duplicate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    github = FakeGithub(
        open_prs=[{"number": 108, "head": {"ref": "fix/pillow-bump", "sha": "f" * 40}}],
        pr_files={108: ["requirements/requirements.lock.txt"]},
    )
    git = FakeGit()
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert git.pushes == [] and github.created == [] and github.updated == []
    assert "PR #108" in capsys.readouterr().out


def test_dry_run_never_pushes_or_calls_github(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    assert mpl.publish(report_data=data, github=None, git=None, dry_run=True) == 0


def test_fork_pr_with_maintenance_branch_name_is_not_treated_as_own_pr(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    github = FakeGithub(
        open_prs=[{
            "number": 109,
            "head": {
                "ref": mpl.MAINTENANCE_BRANCH,
                "sha": "a" * 40,
                "repo": {"full_name": "someone/CTIParsor"},
            },
        }],
        pr_files={109: ["requirements/requirements.lock.txt"]},
    )
    git = FakeGit(remote_sha="b" * 40, locks_match=False)
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert git.pushes == [] and github.created == [] and github.updated == []


def test_new_pr_always_pushes_fresh_commit_even_when_stale_remote_branch_matches_locks(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _, data = mpl.prepare(
        repo_root=repo,
        lock_runner=_upgrade_a,
        audit_runner=lambda _req: (0, "audit ok\n"),
    )
    stale_sha = "f" * 40
    github = FakeGithub()
    git = FakeGit(remote_sha=stale_sha, locks_match=True)
    assert mpl.publish(report_data=data, github=github, git=git) == 0
    assert len(git.pushes) == 1 and git.pushes[0][3] == stale_sha
    assert len(github.created) == 1 and github.updated == []


# ── Workflow and documentation checks ────────────────────────────────────────


def test_workflow_follows_security_and_scheduling_invariants() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    parsed = yaml.safe_load(text)
    triggers = parsed.get("on", parsed.get(True))
    assert "schedule" in triggers and "workflow_dispatch" in triggers and "pull_request" not in triggers
    assert triggers["schedule"] == [{"cron": "17 6 1 1,4,7,10 *"}]
    assert parsed["permissions"] == {"contents": "read"}
    assert parsed["concurrency"]["cancel-in-progress"] is False

    job = parsed["jobs"]["maintain-locks"]
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}

    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses and all(re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref) for ref in uses), uses
    assert "persist-credentials: false" in text
    assert "ref: main" in text
    assert 'TARGET_REF != "refs/heads/main"' in text or '"$TARGET_REF" != "refs/heads/main"' in text
    assert "secrets." not in text
    assert "merge" not in "\n".join(s.get("run", "") for s in job["steps"]).lower()

    prepare_step = next(s for s in job["steps"] if "prepare" in s.get("run", ""))
    assert "GH_TOKEN" not in prepare_step.get("env", {})
    publish_step = next(s for s in job["steps"] if "publish" in s.get("run", ""))
    assert publish_step["env"]["GH_TOKEN"] == "${{ github.token }}"


def test_dependencies_doc_documents_automation_and_manual_recovery() -> None:
    text = (ROOT / "docs" / "dependencies.md").read_text(encoding="utf-8")
    normalized = " ".join(text.split())
    assert "### Quarterly maintenance workflow" in text
    assert "#### Automated quarterly lock PR" in text
    assert "#### Manual recovery" in text
    assert "python-locks-maintenance.yml" in text
    assert "Allow GitHub Actions to create and approve pull requests" in normalized
