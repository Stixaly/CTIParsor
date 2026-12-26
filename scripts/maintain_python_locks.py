#!/usr/bin/env python3
"""Quarterly Python lock maintenance by pull request (#1463, ADR-0075, ADR-0080).

Two phases keep credentials off the dependency resolver:

  prepare   runs `scripts/lock.sh` with LOCK_FLAGS=--upgrade (without GH_TOKEN), checks
            that human-managed manifests and compatibility caps were not edited, checks
            shared-version coherence across all eight locks, checks the ruff and reuse
            pre-commit hooks (#1176), summarizes the changes, and runs the #1460 audit
            (`scripts/audit_locks.py`).  Writes a JSON report for `publish`.
  publish   reads the JSON report and (with GH_TOKEN) opens or updates a single summary
            pull request on `chore/quarterly-python-locks` -> `main`.  It never merges,
            never enables auto-merge, refuses to compete with another open PR touching
            Python locks or manifests, and refuses to overwrite manual edits on the
            maintenance branch.

    python scripts/maintain_python_locks.py prepare --report-out lock-maintenance.json
    GH_TOKEN=... python scripts/maintain_python_locks.py publish \
        --report-in lock-maintenance.json --repo Stixaly/CTIParsor
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packaging.markers import Marker  # noqa: E402

from scripts.audit_locks import (  # noqa: E402
    EXCEPTIONS_FILE,
    LOCKS,
    TARGET,
    AuditError,
    Pin,
    audit_lock,
    load_exceptions,
    read_pins,
    report,
    scan,
)

MAINTENANCE_BRANCH = "chore/quarterly-python-locks"
BASE_BRANCH = "main"
LOCK_PATHS = tuple(f"requirements/{name}" for name in LOCKS)
MANIFEST_FILES = (
    "requirements.txt",
    "requirements-full.txt",
    "requirements-api.txt",
    "requirements-dev.txt",
    "requirements-audit.txt",
    "requirements-opencti.txt",
    "requirements-opencti-overrides.txt",
    "requirements-docs.txt",
)
# Keep in sync with tests/test_community_files_issue_941.py (#1176).
LOCKED_HOOKS = {
    "ruff": "astral-sh/ruff-pre-commit",
    "reuse": "fsfe/reuse-tool",
}
NOT_SHIPPED = ("diskcache",)
BOT_NAME = "github-actions[bot]"
BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
API = "https://api.github.com"
MANUAL_RECOVERY_DOC = "docs/dependencies.md#manual-recovery"
_LOCK_TIMEOUT_S = 900
_HTTP_TIMEOUT_S = 60
_PR_TITLE_PREFIX = "chore(deps): quarterly Python lock maintenance"
_MANIFEST_RE = re.compile(r"^requirements/requirements.*\.txt$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_CREDENTIAL_HELPER = (
    '!f() { [ "$1" = get ] && printf "username=x-access-token\\npassword=%s\\n" "$GH_TOKEN"; }; f'
)


class ResolutionError(Exception):
    """`scripts/lock.sh` failed or timed out while resolving the locks."""


class ConsistencyError(Exception):
    """The regenerated locks violated a coherence, manifest, or pre-commit invariant."""


class GithubError(Exception):
    """A GitHub API call failed or returned an unexpected payload."""


@dataclass(frozen=True)
class LockChange:
    """Changes inside a single lock file."""

    lock: str
    upgraded: list[list[Any]] = field(default_factory=list)
    added: list[list[Any]] = field(default_factory=list)
    removed: list[list[Any]] = field(default_factory=list)
    hash_only: bool = False


@dataclass(frozen=True)
class LockDiff:
    """Summary of changes across all eight lock files."""

    changes: list[LockChange] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)


def _write_summary(markdown: str) -> None:
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"{markdown}\n")


def _active_on_target(pin: Pin) -> bool:
    """Whether a pin's environment marker holds on TARGET (Linux x86_64, CPython 3.14)."""
    if not pin.marker:
        return True
    return bool(Marker(pin.marker).evaluate(TARGET))


def _pin_map(pins: list[Pin], *, target_only: bool = False) -> dict[str, set[str]]:
    """Map canonical package names to their pinned versions."""
    out: dict[str, set[str]] = defaultdict(set)
    for pin in pins:
        if target_only and not _active_on_target(pin):
            continue
        out[pin.name].add(pin.version)
    return dict(out)


def check_precommit_hooks(precommit_text: str, ci_lock_text: str) -> list[str]:
    """Verify full-SHA revs and that ruff/reuse match requirements-ci.lock.txt (#1176)."""
    problems: list[str] = []
    revs = re.findall(r"rev:\s*(\S+)", precommit_text)
    if not revs:
        problems.append("no rev: line found in .pre-commit-config.yaml")
    for rev in revs:
        if not _SHA_RE.fullmatch(rev):
            problems.append(f"pre-commit rev {rev!r} is not a 40-character commit SHA")
    for package, repo in LOCKED_HOOKS.items():
        locked = re.search(rf"(?m)^{package}==(\d+\.\d+\.\d+)", ci_lock_text)
        stated = re.search(rf"{re.escape(repo)}\s*\n\s*rev:\s*\S+\s*#\s*v(\d+\.\d+\.\d+)", precommit_text)
        if not locked:
            problems.append(f"requirements-ci.lock.txt does not pin {package}")
        elif not stated:
            problems.append(f"the {package} pre-commit rev carries no version comment")
        elif stated.group(1) != locked.group(1):
            problems.append(
                f"the {package} pre-commit hook says v{stated.group(1)}, "
                f"but requirements-ci.lock.txt pins {locked.group(1)} (#1176)"
            )
    return problems


def check_lock_consistency(requirements_dir: Path, precommit_path: Path) -> list[str]:
    """Check hashes, shared versions across worker/api/ci/torch, exclusions, and hooks."""
    problems: list[str] = []
    extra_locks = sorted(p.name for p in requirements_dir.glob("*.lock.txt") if p.name not in LOCKS)
    for name in extra_locks:
        problems.append(f"unexpected lock file not listed in scripts/audit_locks.py: {name}")

    parsed: dict[str, list[Pin]] = {}
    for lock in LOCKS:
        try:
            pins = read_pins(requirements_dir / lock)
        except AuditError as exc:
            problems.append(f"{lock}: {exc}")
            continue
        parsed[lock] = pins
        for pin in pins:
            if not pin.hashed:
                problems.append(f"{lock}: {pin.name}=={pin.version} has no sha256 hash")
            if pin.name in NOT_SHIPPED:
                problems.append(f"{lock}: forbidden package {pin.name}=={pin.version} is present")

    full_pins = parsed.get("requirements.lock.txt")
    if full_pins is not None:
        full_all = _pin_map(full_pins)
        full_target = _pin_map(full_pins, target_only=True)

        torch_pins = parsed.get("requirements-torch.lock.txt")
        if torch_pins is not None:
            torch_versions = sorted(_pin_map(torch_pins).get("torch", set()))
            full_torch_cpu = sorted(v for v in full_all.get("torch", set()) if "+cpu" in v)
            if len(torch_versions) != 1 or "+cpu" not in torch_versions[0]:
                problems.append(
                    f"requirements-torch.lock.txt must pin a single +cpu torch build, found {torch_versions}"
                )
            elif torch_versions != full_torch_cpu:
                problems.append(
                    f"requirements-torch.lock.txt pins torch {torch_versions}, "
                    f"but requirements.lock.txt pins +cpu versions {full_torch_cpu}"
                )

        api_pins = parsed.get("requirements-api.lock.txt")
        if api_pins is not None:
            api_all = _pin_map(api_pins)
            api_target = _pin_map(api_pins, target_only=True)
            for pkg, versions in sorted(api_all.items()):
                if pkg not in full_all:
                    problems.append(f"requirements-api.lock.txt pins {pkg} which is absent from requirements.lock.txt")
                elif not versions <= full_all[pkg]:
                    problems.append(
                        f"requirements-api.lock.txt pins {pkg} {sorted(versions)}, "
                        f"diverging from requirements.lock.txt {sorted(full_all[pkg])}"
                    )
                elif api_target.get(pkg, set()) != full_target.get(pkg, set()):
                    problems.append(
                        f"requirements-api.lock.txt active {pkg} {sorted(api_target.get(pkg, set()))} "
                        f"!= requirements.lock.txt {sorted(full_target.get(pkg, set()))} on TARGET"
                    )

        ci_pins = parsed.get("requirements-ci.lock.txt")
        if ci_pins is not None:
            ci_all = _pin_map(ci_pins)
            ci_target = _pin_map(ci_pins, target_only=True)
            for pkg in sorted(ci_all.keys() & full_all.keys()):
                if not ci_all[pkg] <= full_all[pkg]:
                    problems.append(
                        f"requirements-ci.lock.txt pins {pkg} {sorted(ci_all[pkg])}, "
                        f"diverging from requirements.lock.txt {sorted(full_all[pkg])}"
                    )
                elif ci_target.get(pkg, set()) != full_target.get(pkg, set()):
                    problems.append(
                        f"requirements-ci.lock.txt active {pkg} {sorted(ci_target.get(pkg, set()))} "
                        f"!= requirements.lock.txt {sorted(full_target.get(pkg, set()))} on TARGET"
                    )

    ci_lock_path = requirements_dir / "requirements-ci.lock.txt"
    if not precommit_path.is_file():
        problems.append(f"missing pre-commit config: {precommit_path.name}")
    elif ci_lock_path.is_file():
        problems.extend(
            check_precommit_hooks(
                precommit_path.read_text(encoding="utf-8"),
                ci_lock_path.read_text(encoding="utf-8"),
            )
        )
    return problems


def snapshot_files(folder: Path, names: Iterable[str]) -> dict[str, bytes | None]:
    """Read raw bytes of each named file (or None when absent)."""
    return {name: (folder / name).read_bytes() if (folder / name).is_file() else None for name in names}


def snapshot_pins(folder: Path, names: Iterable[str]) -> dict[str, dict[str, set[str]]]:
    """Read `{lock: {package: set(versions)}}` for each lock that parses cleanly."""
    out: dict[str, dict[str, set[str]]] = {}
    for name in names:
        try:
            out[name] = _pin_map(read_pins(folder / name))
        except AuditError:
            out[name] = {}
    return out


def check_manifests_unchanged(
    before: dict[str, bytes | None],
    after: dict[str, bytes | None],
) -> list[str]:
    """Fail if resolution altered any human-managed requirement manifest or cap."""
    problems: list[str] = []
    for name in sorted(before.keys() | after.keys()):
        if before.get(name) != after.get(name):
            problems.append(
                f"human-managed manifest requirements/{name} changed during lock resolution; "
                "compatibility caps must only be edited intentionally"
            )
    return problems


def summarize_lock_changes(
    before_bytes: dict[str, bytes | None],
    after_bytes: dict[str, bytes | None],
    before_pins: dict[str, dict[str, set[str]]],
    after_pins: dict[str, dict[str, set[str]]],
) -> LockDiff:
    """Summarize pin and byte-level changes across all locks in LOCKS."""
    changes: list[LockChange] = []
    for lock in LOCKS:
        if before_bytes.get(lock) == after_bytes.get(lock):
            continue
        old_map = before_pins.get(lock, {})
        new_map = after_pins.get(lock, {})
        upgraded: list[list[Any]] = []
        added: list[list[Any]] = []
        removed: list[list[Any]] = []
        for pkg in sorted(old_map.keys() | new_map.keys()):
            old_v = sorted(old_map.get(pkg, set()))
            new_v = sorted(new_map.get(pkg, set()))
            if not old_v and new_v:
                added.append([pkg, new_v])
            elif old_v and not new_v:
                removed.append([pkg, old_v])
            elif old_v != new_v:
                upgraded.append([pkg, old_v, new_v])
        hash_only = not (upgraded or added or removed)
        changes.append(
            LockChange(
                lock=lock,
                upgraded=upgraded,
                added=added,
                removed=removed,
                hash_only=hash_only,
            )
        )
    return LockDiff(changes=changes)


def _tail(text: str, lines: int = 30) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def run_lock_upgrade(repo_root: Path) -> None:
    """Execute `scripts/lock.sh` with LOCK_FLAGS=--upgrade and no GitHub tokens in env."""
    env = {k: v for k, v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    env["LOCK_FLAGS"] = "--upgrade"
    try:
        proc = subprocess.run(
            ["sh", "scripts/lock.sh"],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=_LOCK_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ResolutionError(
            f"scripts/lock.sh timed out after {_LOCK_TIMEOUT_S}s. See {MANUAL_RECOVERY_DOC}."
        ) from exc
    if proc.returncode != 0:
        detail = _tail((proc.stderr or "") + "\n" + (proc.stdout or ""))
        raise ResolutionError(
            f"scripts/lock.sh failed (exit {proc.returncode}). See {MANUAL_RECOVERY_DOC}.\n{detail}".rstrip()
        )


def run_audit(
    requirements_dir: Path,
    scanner: Callable[[Path], list[dict]] = scan,
) -> tuple[int, str]:
    """Run the #1460 lock audit without exiting the process."""
    try:
        exceptions = load_exceptions(requirements_dir / EXCEPTIONS_FILE)
    except (OSError, ValueError, AuditError) as exc:
        return 1, f"The exceptions cannot be read: {exc}\n"
    results = [audit_lock(lock, exceptions, folder=requirements_dir, scanner=scanner) for lock in LOCKS]
    text = report(results)
    return int(any(r.problems for r in results)), text


def render_diff_markdown(diff: LockDiff) -> str:
    """Format the per-lock pin diff as concise Markdown."""
    lines = [
        "| Lock | Upgraded | Added | Removed | Note |",
        "|---|---:|---:|---:|---|",
    ]
    for change in diff.changes:
        note = "hashes/comments only" if change.hash_only else ""
        lines.append(
            f"| `{change.lock}` | {len(change.upgraded)} | {len(change.added)} | {len(change.removed)} | {note} |"
        )
    for change in diff.changes:
        if change.hash_only:
            continue
        lines.append("")
        lines.append(f"<details><summary><code>{change.lock}</code></summary>")
        lines.append("")
        for pkg, old_v, new_v in change.upgraded:
            lines.append(f"- `{pkg}`: {', '.join(old_v)} -> {', '.join(new_v)}")
        for pkg, new_v in change.added:
            lines.append(f"- added `{pkg}`: {', '.join(new_v)}")
        for pkg, old_v in change.removed:
            lines.append(f"- removed `{pkg}`: {', '.join(old_v)}")
        lines.append("")
        lines.append("</details>")
    return "\n".join(lines)


def render_pr_body(
    diff: LockDiff,
    audit_code: int,
    audit_markdown: str,
    run_url: str = "",
) -> str:
    """Render the single summary PR body."""
    parts = [
        "Quarterly refresh of all eight Python lock files generated together by "
        "`scripts/lock.sh` with `LOCK_FLAGS=--upgrade` (#1463, ADR-0075, ADR-0080).",
        "",
        "## Checks performed",
        "- All eight locks regenerated together from the unchanged `requirements/*.txt` manifests.",
        "- Compatibility caps were kept untouched; major upgrades past a cap are handled in separate PRs.",
        "- Shared versions verified across `requirements.lock.txt`, `requirements-api.lock.txt`, "
        "`requirements-ci.lock.txt`, and `requirements-torch.lock.txt` (`+cpu`), with `diskcache` excluded "
        "and SHA-256 hashes present on every pin.",
        "- Pre-commit hook pins for `ruff` and `reuse` verified against `requirements-ci.lock.txt` (#1176).",
        "- Dependency audit (`scripts/audit_locks.py`, #1460) executed below.",
        "",
        "## Changes",
        render_diff_markdown(diff),
        "",
        "## Audit (#1460)",
    ]
    if audit_code != 0:
        parts.extend(
            [
                "",
                "> [!WARNING]",
                "> `scripts/audit_locks.py` reported findings or expired exceptions. "
                "Do not merge until every finding is fixed or reviewed in `SECURITY.md` "
                "and `requirements/audit-exceptions.toml`.",
                "",
            ]
        )
    parts.extend(
        [
            audit_markdown.strip(),
            "",
            "## Before merging",
            "- **No auto-merge.** A maintainer must review this PR and wait for all required checks "
            "(including `dependency-audit` / #1460).",
            "- Pull requests created or updated with `GITHUB_TOKEN` do not always trigger `pull_request` "
            "workflows automatically. If required checks stay missing, close and reopen this PR (or push "
            "a follow-up commit) to run CI.",
            f"- For conflicts, hook bumps, or manual takeover, see `{MANUAL_RECOVERY_DOC}`.",
        ]
    )
    if run_url:
        parts.extend(["", f"Workflow run: {run_url}"])
    return "\n".join(parts) + "\n"


def _pr_title(now: datetime | None = None) -> str:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m")
    return f"{_PR_TITLE_PREFIX} ({stamp})"


def _is_lock_or_manifest(path: str) -> bool:
    return path in LOCK_PATHS or bool(_MANIFEST_RE.match(path))


def prepare(
    *,
    repo_root: Path = _ROOT,
    report_out: Path | None = None,
    lock_runner: Callable[[Path], None] = run_lock_upgrade,
    audit_runner: Callable[[Path], tuple[int, str]] = run_audit,
    run_url: str = "",
    fail_on_audit: bool = False,
    now: datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """Regenerate locks, verify invariants, audit, and write the handoff report."""
    requirements_dir = repo_root / "requirements"
    precommit_path = repo_root / ".pre-commit-config.yaml"
    before_manifests = snapshot_files(requirements_dir, MANIFEST_FILES)
    before_locks = snapshot_files(requirements_dir, LOCKS)
    before_pins = snapshot_pins(requirements_dir, LOCKS)

    data: dict[str, Any] = {
        "status": "unknown",
        "changed": False,
        "audit_exit_code": 0,
        "audit_markdown": "",
        "pr_title": _pr_title(now),
        "pr_body": "",
        "problems": [],
        "changes": [],
    }

    def _finish(code: int) -> tuple[int, dict[str, Any]]:
        if report_out is not None:
            report_out.parent.mkdir(parents=True, exist_ok=True)
            report_out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return code, data

    try:
        lock_runner(repo_root)
    except ResolutionError as exc:
        message = str(exc)
        data["status"] = "resolution_failed"
        data["problems"] = [message]
        _write_summary(f"### Python lock maintenance failed\n\n```\n{message}\n```\n")
        print(f"ERROR: {message}", file=sys.stderr)
        return _finish(1)

    after_manifests = snapshot_files(requirements_dir, MANIFEST_FILES)
    problems = check_manifests_unchanged(before_manifests, after_manifests)
    problems.extend(check_lock_consistency(requirements_dir, precommit_path))
    if problems:
        data["status"] = "consistency_failed"
        data["problems"] = problems
        bullets = "\n".join(f"- {p}" for p in problems)
        _write_summary(
            f"### Python lock consistency check failed\n\n{bullets}\n\n"
            f"No pull request was opened. See `{MANUAL_RECOVERY_DOC}`."
        )
        print("ERROR: consistency checks failed:\n" + bullets, file=sys.stderr)
        return _finish(1)

    after_locks = snapshot_files(requirements_dir, LOCKS)
    after_pins = snapshot_pins(requirements_dir, LOCKS)
    diff = summarize_lock_changes(before_locks, after_locks, before_pins, after_pins)
    data["changes"] = [asdict(c) for c in diff.changes]

    if not diff.has_changes:
        data["status"] = "no_changes"
        data["changed"] = False
        _write_summary("### Python lock maintenance\n\nNo changes across the eight lock files.")
        print("No Python lock changes.")
        return _finish(0)

    audit_code, audit_markdown = audit_runner(requirements_dir)
    data["status"] = "ready"
    data["changed"] = True
    data["audit_exit_code"] = audit_code
    data["audit_markdown"] = audit_markdown
    data["pr_body"] = render_pr_body(diff, audit_code, audit_markdown, run_url=run_url)
    _write_summary(f"### Python lock maintenance\n\n{render_diff_markdown(diff)}\n\n{audit_markdown}")
    print(f"Prepared updates for {len(diff.changes)} lock file(s) (audit exit {audit_code}).")
    if fail_on_audit and audit_code != 0:
        return _finish(audit_code)
    return _finish(0)


class GithubClient:
    """Minimal GitHub REST client for reading and opening/updating the maintenance PR."""

    def __init__(self, repo: str, token: str, api_base: str = API) -> None:
        self.repo = repo
        self.token = token
        self.api_base = api_base.rstrip("/")

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"{self.api_base}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT_S) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise GithubError(f"GitHub API {method} {path} failed (HTTP {exc.code}): {detail}") from exc
        except urllib.error.URLError as exc:
            raise GithubError(f"GitHub API {method} {path} failed: {exc.reason}") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise GithubError(f"GitHub API {method} {path} returned invalid JSON") from exc

    def list_open_prs(self, base: str = BASE_BRANCH) -> list[dict[str, Any]]:
        prs: list[dict[str, Any]] = []
        page = 1
        while page <= 30:
            query = urllib.parse.urlencode({"state": "open", "base": base, "per_page": 100, "page": page})
            data = self._request("GET", f"/repos/{self.repo}/pulls?{query}")
            if not isinstance(data, list):
                raise GithubError("unexpected response shape listing pull requests")
            prs.extend(data)
            if len(data) < 100:
                break
            page += 1
        return prs

    def list_pr_files(self, number: int) -> list[str]:
        files: list[str] = []
        page = 1
        while page <= 30:
            query = urllib.parse.urlencode({"per_page": 100, "page": page})
            data = self._request("GET", f"/repos/{self.repo}/pulls/{number}/files?{query}")
            if not isinstance(data, list):
                raise GithubError(f"unexpected response shape listing files for PR #{number}")
            files.extend(item["filename"] for item in data if isinstance(item, dict) and "filename" in item)
            if len(data) < 100:
                break
            page += 1
        return files

    def create_pr(self, title: str, body: str, head: str, base: str = BASE_BRANCH) -> dict[str, Any]:
        data = self._request(
            "POST",
            f"/repos/{self.repo}/pulls",
            {"title": title, "body": body, "head": head, "base": base},
        )
        if not isinstance(data, dict) or "number" not in data:
            raise GithubError("unexpected response shape creating pull request")
        return data

    def update_pr(self, number: int, title: str, body: str) -> dict[str, Any]:
        data = self._request(
            "PATCH",
            f"/repos/{self.repo}/pulls/{number}",
            {"title": title, "body": body},
        )
        if not isinstance(data, dict) or "number" not in data:
            raise GithubError(f"unexpected response shape updating PR #{number}")
        return data


class GitClient:
    """Thin git wrapper that commits only LOCK_PATHS and pushes with --force-with-lease."""

    def __init__(self, repo_root: Path, token: str) -> None:
        self.repo_root = repo_root
        self.token = token

    def _run(self, args: list[str], *, auth: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
        cmd = ["git"]
        if auth:
            cmd.extend(["-c", "credential.helper=", "-c", f"credential.helper={_CREDENTIAL_HELPER}"])
        cmd.extend(args)
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        if auth:
            env["GH_TOKEN"] = self.token
        else:
            env.pop("GH_TOKEN", None)
        return subprocess.run(
            cmd,
            cwd=self.repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=check,
        )

    def remote_branch_sha(self, branch: str) -> str | None:
        proc = self._run(["ls-remote", "--heads", "origin", branch], auth=True)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == f"refs/heads/{branch}":
                return parts[0]
        return None

    def remote_locks_match(self, branch: str, lock_paths: Iterable[str]) -> bool:
        self._run(["fetch", "--no-tags", "--depth=1", "origin", f"refs/heads/{branch}"], auth=True)
        for rel in lock_paths:
            local = (self.repo_root / rel).read_bytes()
            proc = subprocess.run(
                ["git", "show", f"FETCH_HEAD:{rel}"],
                cwd=self.repo_root,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0 or proc.stdout != local:
                return False
        return True

    def branch_tip_is_bots(self, branch: str, sha: str) -> bool:
        """Whether `branch` still ends, at `sha`, with a commit this script wrote: nobody pushed after it."""
        self._run(["fetch", "--no-tags", "--depth=1", "origin", f"refs/heads/{branch}"], auth=True)
        tip = self._run(["log", "-1", "--format=%H %ae %ce", "FETCH_HEAD"]).stdout.split()
        return tip == [sha, BOT_EMAIL, BOT_EMAIL]

    def commit_and_push_locks(
        self,
        branch: str,
        message: str,
        lock_paths: Iterable[str],
        expected_remote_sha: str | None,
    ) -> None:
        paths = list(lock_paths)
        self._run(["config", "user.name", BOT_NAME])
        self._run(["config", "user.email", BOT_EMAIL])
        self._run(["checkout", "-B", branch])
        self._run(["add", "--", *paths])
        self._run(["commit", "-m", message])
        lease = f"--force-with-lease=refs/heads/{branch}:{expected_remote_sha or ''}"
        self._run(["push", lease, "origin", f"HEAD:refs/heads/{branch}"], auth=True)


def _may_overwrite(git: GitClient, remote_sha: str | None) -> bool:
    """False, with the reason printed, when the maintenance branch holds a commit someone else pushed (#1640)."""
    if remote_sha is None or git.branch_tip_is_bots(MAINTENANCE_BRANCH, remote_sha):
        return True
    msg = (
        f"Skipped pushing the regenerated locks because `{MAINTENANCE_BRANCH}` ends with a commit this workflow "
        "did not write. Merge those edits, or delete the branch, then run the workflow again."
    )
    print(msg)
    _write_summary(f"### Python lock maintenance skipped\n\n{msg}")
    return False


def publish(
    *,
    report_data: dict[str, Any],
    github: GithubClient | None = None,
    git: GitClient | None = None,
    dry_run: bool = False,
) -> int:
    """Open or update the single maintenance PR from a `prepare` report."""
    status = report_data.get("status")
    audit_code = int(report_data.get("audit_exit_code", 0))
    if status == "no_changes" or not report_data.get("changed"):
        if status == "no_changes":
            print("No changes to publish.")
            return 0
        print(f"Skipping publish because prepare status is {status!r}.", file=sys.stderr)
        return 1
    if status != "ready":
        print(f"Skipping publish because prepare status is {status!r}.", file=sys.stderr)
        return 1

    title = str(report_data["pr_title"])
    body = str(report_data["pr_body"])
    if dry_run:
        print(f"Dry run: would propose {title!r} on {MAINTENANCE_BRANCH}.")
        _write_summary(f"### Python lock maintenance (dry run)\n\nWould propose `{title}` on `{MAINTENANCE_BRANCH}`.")
        return audit_code

    if github is None or git is None:
        raise ValueError("github and git clients are required when dry_run is False")

    open_prs = github.list_open_prs(BASE_BRANCH)
    existing: dict[str, Any] | None = None
    existing_files: list[str] = []
    target_repo = str(getattr(github, "repo", "") or "")
    for pr in open_prs:
        number = int(pr["number"])
        head = pr.get("head", {})
        head_ref = str(head.get("ref", ""))
        head_repo = str((head.get("repo") or {}).get("full_name") or "")
        files = github.list_pr_files(number)
        same_repo = not head_repo or not target_repo or head_repo == target_repo
        if head_ref == MAINTENANCE_BRANCH and same_repo:
            existing = pr
            existing_files = files
            continue
        conflicting = [path for path in files if _is_lock_or_manifest(path)]
        if conflicting:
            msg = (
                f"Skipped opening maintenance PR because open PR #{number} ({head_ref}) "
                f"already touches {', '.join(conflicting)}."
            )
            print(msg)
            _write_summary(f"### Python lock maintenance skipped\n\n{msg}")
            return 0

    if existing is not None:
        number = int(existing["number"])
        extra_files = [path for path in existing_files if path not in LOCK_PATHS]
        if extra_files:
            msg = (
                f"Skipped updating existing maintenance PR #{number} because it contains "
                f"non-lock edits ({', '.join(extra_files)}). Review it manually."
            )
            print(msg)
            _write_summary(f"### Python lock maintenance skipped\n\n{msg}")
            return 0
        if git.remote_locks_match(MAINTENANCE_BRANCH, LOCK_PATHS):
            msg = f"Existing maintenance PR #{number} already matches the regenerated locks."
            print(msg)
            _write_summary(f"### Python lock maintenance\n\n{msg}")
            return audit_code
        expected_sha = str(existing.get("head", {}).get("sha") or "") or None
        if not _may_overwrite(git, expected_sha):
            return 0
        git.commit_and_push_locks(MAINTENANCE_BRANCH, title, LOCK_PATHS, expected_sha)
        github.update_pr(number, title, body)
        msg = f"Updated existing maintenance PR #{number} on `{MAINTENANCE_BRANCH}`."
        print(msg)
        _write_summary(f"### Python lock maintenance\n\n{msg}")
        return audit_code

    remote_sha = git.remote_branch_sha(MAINTENANCE_BRANCH)
    if not _may_overwrite(git, remote_sha):
        return 0
    git.commit_and_push_locks(MAINTENANCE_BRANCH, title, LOCK_PATHS, remote_sha)
    created = github.create_pr(title, body, MAINTENANCE_BRANCH, BASE_BRANCH)
    msg = f"Opened maintenance PR #{created['number']} on `{MAINTENANCE_BRANCH}` (no auto-merge)."
    print(msg)
    _write_summary(f"### Python lock maintenance\n\n{msg}")
    return audit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    prep = sub.add_parser("prepare", help="Regenerate, verify, and audit all eight Python locks")
    prep.add_argument("--report-out", type=Path, required=True, help="JSON handoff file path")
    prep.add_argument("--run-url", default="", help="URL of the workflow run for the PR body")
    prep.add_argument("--fail-on-audit", action="store_true", help="Exit non-zero when #1460 audit fails")

    pub = sub.add_parser("publish", help="Open or update the single maintenance PR from a report")
    pub.add_argument("--report-in", type=Path, required=True, help="JSON handoff file written by prepare")
    pub.add_argument("--repo", default=os.getenv("GITHUB_REPOSITORY", ""), help="owner/repo")
    pub.add_argument("--dry-run", action="store_true", help="Do not push or call the GitHub API")

    args = parser.parse_args(argv)
    if args.command == "prepare":
        code, _ = prepare(
            repo_root=_ROOT,
            report_out=args.report_out,
            run_url=args.run_url,
            fail_on_audit=args.fail_on_audit,
        )
        return code

    report_data = json.loads(args.report_in.read_text(encoding="utf-8"))
    if args.dry_run:
        return publish(report_data=report_data, dry_run=True)

    token = os.getenv("GH_TOKEN", "")
    if not token:
        print("ERROR: GH_TOKEN is required to publish the maintenance PR.", file=sys.stderr)
        return 1
    if not args.repo:
        print("ERROR: --repo (or GITHUB_REPOSITORY) is required.", file=sys.stderr)
        return 1
    try:
        return publish(
            report_data=report_data,
            github=GithubClient(args.repo, token),
            git=GitClient(_ROOT, token),
            dry_run=False,
        )
    except (GithubError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: failed to publish maintenance PR: {exc}", file=sys.stderr)
        _write_summary(f"### Python lock maintenance publish failed\n\n```\n{exc}\n```")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
